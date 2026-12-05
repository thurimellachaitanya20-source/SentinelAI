import { FormEvent, useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type {
  AlertDetail,
  AlertDisposition,
  AlertItem,
  AlertSeverity,
  DetectorType,
} from "../types/api";
import {
  ALERT_DISPOSITION_LABELS,
  MAX_ALERT_RATIONALE_LENGTH,
  validateAlertReview,
} from "../utils/alertReview";
import { DEFAULT_PAGE_SIZE, getPaginationState } from "../utils/pagination";

interface Props {
  refreshSignal?: number;
  onUpdated?: () => void;
}

function dispositionBadgeClass(disposition: AlertDisposition): string {
  if (disposition === "true_positive") return "badge badge-ok";
  if (disposition === "false_positive") return "badge badge-planned";
  return "badge badge-warn";
}

export default function AlertsPanel({ refreshSignal = 0, onUpdated }: Props) {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [total, setTotal] = useState(0);
  const [dispositionCounts, setDispositionCounts] = useState<Record<AlertDisposition, number>>({
    needs_review: 0,
    true_positive: 0,
    false_positive: 0,
  });
  const [offset, setOffset] = useState(0);
  const [detectorType, setDetectorType] = useState<DetectorType | "">("");
  const [severity, setSeverity] = useState<AlertSeverity | "">("");
  const [dispositionFilter, setDispositionFilter] = useState<AlertDisposition | "">("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [detail, setDetail] = useState<AlertDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const [formDisposition, setFormDisposition] = useState<AlertDisposition>("needs_review");
  const [formRationale, setFormRationale] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listAlerts({
        detector_type: detectorType,
        severity,
        disposition: dispositionFilter,
        limit: DEFAULT_PAGE_SIZE,
        offset,
      });
      setAlerts(res.items);
      setTotal(res.total);
      setDispositionCounts(
        res.disposition_counts ?? {
          needs_review: 0,
          true_positive: 0,
          false_positive: 0,
        }
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load alerts.");
    } finally {
      setLoading(false);
    }
  }, [detectorType, severity, dispositionFilter, offset]);

  const loadAlertDetail = useCallback(async (alertId: string) => {
    setDetailLoading(true);
    setDetailError(null);
    try {
      const data = await api.getAlertDetail(alertId);
      setDetail(data);
      setFormDisposition(data.disposition);
      setFormRationale(data.analyst_rationale ?? "");
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : "Failed to load alert details.");
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts, refreshSignal]);

  useEffect(() => {
    if (selectedAlertId) {
      setSaveMessage(null);
      setSaveError(null);
      void loadAlertDetail(selectedAlertId);
    } else {
      setDetail(null);
    }
  }, [selectedAlertId, loadAlertDetail]);

  const handleSaveReview = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedAlertId) return;

    const check = validateAlertReview(formDisposition, formRationale);
    if (!check.valid) {
      setSaveError(check.error);
      setSaveMessage(null);
      return;
    }

    setSaving(true);
    setSaveError(null);
    setSaveMessage(null);
    const prevHistoryLen = detail?.review_history.length ?? 0;

    try {
      const updated = await api.reviewAlert(selectedAlertId, {
        disposition: formDisposition,
        analyst_rationale: check.cleanedRationale,
      });
      setDetail(updated);
      setFormDisposition(updated.disposition);
      setFormRationale(updated.analyst_rationale ?? "");
      setSaveMessage(
        updated.review_history.length > prevHistoryLen
          ? "Alert review and audit history saved."
          : "No changes detected; existing review kept."
      );
      await loadAlerts();
      onUpdated?.();
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : "Failed to save alert review.");
    } finally {
      setSaving(false);
    }
  };

  const pagination = getPaginationState(offset, DEFAULT_PAGE_SIZE, total, alerts.length);

  return (
    <>
      <section className="card" aria-label="Detection Alerts">
        <div className="toolbar">
          <div>
            <h2 className="section-title" style={{ margin: 0 }}>
              Detection Alerts ({total})
            </h2>
            <div
              className="health-strip"
              aria-label="Alert Disposition Counts"
              style={{ marginTop: "0.45rem" }}
            >
              <span className="badge badge-warn">
                Needs Review: {dispositionCounts.needs_review ?? 0}
              </span>
              <span className="badge badge-ok">
                True Positive: {dispositionCounts.true_positive ?? 0}
              </span>
              <span className="badge badge-planned">
                False Positive: {dispositionCounts.false_positive ?? 0}
              </span>
            </div>
          </div>

          <div className="filters">
            <label className="filter-label">
              Detector
              <select
                value={detectorType}
                onChange={(e) => {
                  setOffset(0);
                  setDetectorType(e.target.value as DetectorType | "");
                }}
              >
                <option value="">All</option>
                <option value="rule_auth">rule_auth</option>
                <option value="ml_nids">ml_nids</option>
              </select>
            </label>
            <label className="filter-label">
              Severity
              <select
                value={severity}
                onChange={(e) => {
                  setOffset(0);
                  setSeverity(e.target.value as AlertSeverity | "");
                }}
              >
                <option value="">All</option>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
              </select>
            </label>
            <label className="filter-label">
              Disposition
              <select
                value={dispositionFilter}
                onChange={(e) => {
                  setOffset(0);
                  setDispositionFilter(e.target.value as AlertDisposition | "");
                }}
              >
                <option value="">All</option>
                <option value="needs_review">Needs Review</option>
                <option value="true_positive">True Positive</option>
                <option value="false_positive">False Positive</option>
              </select>
            </label>
            <button type="button" onClick={() => void loadAlerts()} disabled={loading}>
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>
        </div>

        {error && (
          <p className="alert-box" role="alert">
            {error}
          </p>
        )}

        {!loading && !error && alerts.length === 0 ? (
          <p className="muted">
            {offset > 0 ? "No alerts on this page." : "No alerts match the selected filters."}
          </p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Detector</th>
                  <th>Severity</th>
                  <th>Disposition</th>
                  <th>Confidence</th>
                  <th>Created</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr
                    key={a.id}
                    className={selectedAlertId === a.id ? "row-selected" : undefined}
                  >
                    <td>{a.title}</td>
                    <td>
                      <code>{a.detector_type}</code> / <code>{a.detector_name}</code>
                    </td>
                    <td>
                      <span className={`badge badge-sev-${a.severity}`}>{a.severity}</span>
                    </td>
                    <td>
                      <span className={dispositionBadgeClass(a.disposition)}>
                        {ALERT_DISPOSITION_LABELS[a.disposition]}
                      </span>
                    </td>
                    <td>{a.confidence.toFixed(2)}</td>
                    <td>{new Date(a.created_at).toLocaleString()}</td>
                    <td>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => setSelectedAlertId(a.id)}
                      >
                        {selectedAlertId === a.id ? "Selected" : "Review"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <nav className="pagination-bar" aria-label="Alerts Pagination">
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

      {selectedAlertId && (
        <section className="card detail-panel" aria-label="Alert Review Detail">
          {detailLoading && !detail ? (
            <p className="muted" aria-busy="true">
              Loading alert review details...
            </p>
          ) : detailError ? (
            <p className="alert-box" role="alert">
              {detailError}
            </p>
          ) : detail ? (
            <>
              <div className="toolbar">
                <div>
                  <h3 className="section-title" style={{ margin: 0 }}>
                    {detail.title}
                  </h3>
                  <p className="muted" style={{ margin: "0.2rem 0 0", fontSize: "0.86rem" }}>
                    Alert ID: <code>{detail.id}</code> |{" "}
                    <code>
                      {detail.detector_type}/{detail.detector_name}
                    </code>{" "}
                    | Confidence: {detail.confidence.toFixed(2)}
                  </p>
                </div>
                <div className="actions-row">
                  <span className={dispositionBadgeClass(detail.disposition)}>
                    {ALERT_DISPOSITION_LABELS[detail.disposition]}
                  </span>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => setSelectedAlertId(null)}
                  >
                    Close
                  </button>
                </div>
              </div>

              <p style={{ margin: "0 0 0.6rem" }}>{detail.description}</p>
              <p className="muted" style={{ margin: "0 0 0.75rem", fontSize: "0.86rem" }}>
                <strong>Last Reviewed:</strong>{" "}
                {detail.reviewed_at
                  ? new Date(detail.reviewed_at).toLocaleString()
                  : "Not reviewed yet"}
                {detail.analyst_rationale && (
                  <>
                    {" "}
                    | <strong>Current Rationale:</strong> {detail.analyst_rationale}
                  </>
                )}
              </p>

              <details style={{ marginBottom: "0.9rem" }}>
                <summary style={{ cursor: "pointer", fontSize: "0.88rem" }}>
                  Alert Evidence Payload
                </summary>
                <pre className="json-block" style={{ marginTop: "0.4rem" }}>
                  {JSON.stringify(detail.evidence, null, 2)}
                </pre>
              </details>

              <form className="subcard" onSubmit={(e) => void handleSaveReview(e)}>
                <h4 className="section-title">Analyst Disposition Decision</h4>
                <div className="triage-row">
                  <label className="filter-label">
                    Disposition
                    <select
                      value={formDisposition}
                      onChange={(e) => {
                        setFormDisposition(e.target.value as AlertDisposition);
                        setSaveError(null);
                      }}
                    >
                      <option value="needs_review">Needs Review</option>
                      <option value="true_positive">True Positive</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  </label>
                  <label className="filter-label" style={{ flex: 1 }}>
                    Analyst Rationale ({formRationale.length}/{MAX_ALERT_RATIONALE_LENGTH} — required
                    for True/False Positive; optional for Needs Review)
                    <textarea
                      rows={2}
                      value={formRationale}
                      maxLength={MAX_ALERT_RATIONALE_LENGTH}
                      onChange={(e) => {
                        setFormRationale(e.target.value);
                        setSaveError(null);
                      }}
                      placeholder="Explain why this alert is a true positive, false positive, or needs review..."
                    />
                  </label>
                  <button type="submit" disabled={saving}>
                    {saving ? "Saving..." : "Save Review"}
                  </button>
                </div>
                {saveError && (
                  <p className="alert-box" role="alert" style={{ marginTop: "0.75rem", marginBottom: 0 }}>
                    {saveError}
                  </p>
                )}
                {saveMessage && (
                  <p className="info-box" role="status" style={{ marginTop: "0.75rem", marginBottom: 0 }}>
                    {saveMessage}
                  </p>
                )}
              </form>

              <div className="subcard" style={{ marginTop: "0.9rem" }}>
                <h4 className="section-title">
                  Review Audit History ({detail.review_history.length})
                </h4>
                {detail.review_history.length === 0 ? (
                  <p className="muted" style={{ margin: 0 }}>
                    No analyst review changes recorded yet.
                  </p>
                ) : (
                  <ul className="compact-list">
                    {detail.review_history.map((entry) => (
                      <li key={entry.id}>
                        <code>{new Date(entry.changed_at).toLocaleString()}</code>:{" "}
                        <strong>{ALERT_DISPOSITION_LABELS[entry.previous_disposition]}</strong> →{" "}
                        <strong>{ALERT_DISPOSITION_LABELS[entry.new_disposition]}</strong>
                        {entry.new_rationale && (
                          <>
                            {" "}
                            — Rationale: &ldquo;{entry.new_rationale}&rdquo;
                          </>
                        )}
                        {entry.previous_rationale &&
                          entry.previous_rationale !== entry.new_rationale && (
                            <span className="muted">
                              {" "}
                              (prev: &ldquo;{entry.previous_rationale}&rdquo;)
                            </span>
                          )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </>
          ) : null}
        </section>
      )}
    </>
  );
}
