import { FormEvent, useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type {
  CopilotResponse,
  IncidentDetail,
  IncidentStatus,
  MitreResponse,
} from "../types/api";

interface Props {
  incidentId: string;
  onUpdated: () => void;
}

export default function IncidentDetailPanel({ incidentId, onUpdated }: Props) {
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [triageStatus, setTriageStatus] = useState<IncidentStatus>("new");
  const [analystNotes, setAnalystNotes] = useState("");
  const [savingTriage, setSavingTriage] = useState(false);

  const [enriching, setEnriching] = useState(false);
  const [mappingMitre, setMappingMitre] = useState(false);
  const [mitreFeedback, setMitreFeedback] = useState<MitreResponse | null>(null);

  const [question, setQuestion] = useState(
    "Why does this incident have this risk score, and what should I verify next?"
  );
  const [askingCopilot, setAskingCopilot] = useState(false);
  const [copilotResp, setCopilotResp] = useState<CopilotResponse | null>(null);
  const [downloadingFormat, setDownloadingFormat] = useState<"markdown" | "json" | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const loadDetail = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getIncidentDetail(incidentId);
      setDetail(data);
      setTriageStatus(data.status);
      setAnalystNotes(data.analyst_notes ?? "");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load incident details.");
    } finally {
      setLoading(false);
    }
  }, [incidentId]);

  useEffect(() => {
    setCopilotResp(null);
    setMitreFeedback(null);
    setReportError(null);
    setActionMessage(null);
    void loadDetail();
  }, [loadDetail]);

  const handleSaveTriage = async (e: FormEvent) => {
    e.preventDefault();
    setSavingTriage(true);
    setActionMessage(null);
    try {
      await api.updateIncident(incidentId, {
        status: triageStatus,
        analyst_notes: analystNotes,
      });
      setActionMessage("Triage status and notes saved.");
      await loadDetail();
      onUpdated();
    } catch (err) {
      setActionMessage(err instanceof Error ? err.message : "Failed to save triage update.");
    } finally {
      setSavingTriage(false);
    }
  };

  const handleEnrich = async () => {
    setEnriching(true);
    setActionMessage(null);
    try {
      const res = await api.enrichIncident(incidentId);
      setActionMessage(
        `Threat Intel (${res.source}): reputation=${res.reputation}, TI bonus=+${res.ti_bonus_points}.`
      );
      await loadDetail();
      onUpdated();
    } catch (err) {
      setActionMessage(err instanceof Error ? err.message : "Failed to enrich incident.");
    } finally {
      setEnriching(false);
    }
  };

  const handleMapMitre = async () => {
    setMappingMitre(true);
    setActionMessage(null);
    try {
      const res = await api.mapMitre(incidentId);
      setMitreFeedback(res);
      setActionMessage(`MITRE mapping completed: ${res.mitre_techniques.length} technique(s) mapped.`);
      await loadDetail();
      onUpdated();
    } catch (err) {
      setActionMessage(err instanceof Error ? err.message : "Failed to map MITRE techniques.");
    } finally {
      setMappingMitre(false);
    }
  };

  const handleAskCopilot = async (e: FormEvent) => {
    e.preventDefault();
    if (question.trim().length < 3) return;
    setAskingCopilot(true);
    setActionMessage(null);
    try {
      const res = await api.askCopilot(incidentId, question.trim());
      setCopilotResp(res);
    } catch (err) {
      setActionMessage(err instanceof Error ? err.message : "Copilot request failed.");
    } finally {
      setAskingCopilot(false);
    }
  };

  const handleDownloadReport = async (format: "markdown" | "json") => {
    setDownloadingFormat(format);
    setReportError(null);
    try {
      const { blob, filename } = await api.downloadReport(incidentId, format);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setReportError(err instanceof Error ? err.message : "Failed to download report.");
    } finally {
      setDownloadingFormat(null);
    }
  };

  if (loading && !detail) {
    return (
      <section className="card" aria-busy="true">
        Loading incident details...
      </section>
    );
  }

  if (error) {
    return (
      <section className="card alert-box" role="alert">
        {error}
      </section>
    );
  }

  if (!detail) return null;

  return (
    <section className="card detail-panel" aria-label="Incident Investigation Detail">
      <div className="toolbar">
        <div>
          <h2 className="section-title" style={{ margin: 0 }}>
            {detail.title}
          </h2>
          <p className="muted" style={{ margin: "0.2rem 0 0" }}>
            ID: <code>{detail.id}</code> | Entity: <code>{detail.entity_key}</code>
          </p>
        </div>
        <div className="actions-row">
          <button type="button" onClick={() => void handleEnrich()} disabled={enriching}>
            {enriching ? "Enriching..." : "Enrich Threat Intel"}
          </button>
          <button type="button" onClick={() => void handleMapMitre()} disabled={mappingMitre}>
            {mappingMitre ? "Mapping..." : "Map MITRE ATT&CK"}
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => void handleDownloadReport("markdown")}
            disabled={downloadingFormat !== null}
          >
            {downloadingFormat === "markdown" ? "Exporting..." : "Export Markdown"}
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => void handleDownloadReport("json")}
            disabled={downloadingFormat !== null}
          >
            {downloadingFormat === "json" ? "Exporting..." : "Export JSON"}
          </button>
        </div>
      </div>

      {reportError && (
        <p className="alert-box" role="alert">
          Report download failed: {reportError}
        </p>
      )}

      {actionMessage && (
        <p className="info-box" role="status">
          {actionMessage}
        </p>
      )}

      <div className="two-col-grid">
        <div className="subcard">
          <h3 className="section-title">Heuristic Risk Breakdown</h3>
          <p style={{ margin: "0 0 0.5rem" }}>
            <strong>Score:</strong> {detail.risk_score}/100{" "}
            <span className="muted">(triage priority score, not a probability)</span>
          </p>
          <pre className="json-block">{JSON.stringify(detail.risk_breakdown, null, 2)}</pre>
        </div>

        <div className="subcard">
          <h3 className="section-title">Threat Intelligence &amp; MITRE Context</h3>
          <div style={{ margin: "0 0 0.75rem" }}>
            <strong>Threat Intel:</strong>{" "}
            {detail.threat_intel_summary ? (
              (() => {
                const ti = detail.threat_intel_summary;
                const knownKeys = new Set([
                  "indicator",
                  "reputation",
                  "source",
                  "is_synthetic_test",
                  "cache_hit",
                  "ti_bonus_points",
                  "confidence_score",
                  "enriched_at",
                  "note",
                ]);
                const extraEntries = Object.fromEntries(
                  Object.entries(ti).filter(([k]) => !knownKeys.has(k))
                );
                const rep = String(ti.reputation ?? "unknown");
                return (
                  <>
                    <div className="ti-fields">
                      <div className="ti-field">
                        <span className="ti-field-label">Indicator</span>
                        <code>{String(ti.indicator ?? "N/A")}</code>
                      </div>
                      <div className="ti-field">
                        <span className="ti-field-label">Reputation</span>
                        <span
                          className={`badge ${
                            rep === "malicious"
                              ? "badge-err"
                              : rep === "suspicious"
                              ? "badge-warn"
                              : rep === "benign"
                              ? "badge-ok"
                              : "badge-planned"
                          }`}
                        >
                          {rep}
                        </span>
                      </div>
                      <div className="ti-field">
                        <span className="ti-field-label">Source</span>
                        <code>{String(ti.source ?? "unknown")}</code>
                      </div>
                      <div className="ti-field">
                        <span className="ti-field-label">TI Bonus</span>
                        <span>+{Number(ti.ti_bonus_points ?? 0)} pts</span>
                      </div>
                      <div className="ti-field">
                        <span className="ti-field-label">Cache Status</span>
                        <span>{ti.cache_hit ? "Cached (24h TTL)" : "Fresh Lookup"}</span>
                      </div>
                      <div className="ti-field">
                        <span className="ti-field-label">Confidence</span>
                        <span>{Number(ti.confidence_score ?? 0).toFixed(2)}</span>
                      </div>
                    </div>
                    {Boolean(ti.is_synthetic_test) && (
                      <p className="muted" style={{ margin: "0 0 0.5rem", fontSize: "0.82rem" }}>
                        {String(
                          ti.note ??
                            "RFC 5737 synthetic test indicator — not real reputation intelligence."
                        )}
                      </p>
                    )}
                    {Object.keys(extraEntries).length > 0 && (
                      <details style={{ marginTop: "0.35rem" }}>
                        <summary style={{ cursor: "pointer", fontSize: "0.84rem" }}>
                          Additional Threat Intel Fields
                        </summary>
                        <pre className="json-block" style={{ marginTop: "0.35rem" }}>
                          {JSON.stringify(extraEntries, null, 2)}
                        </pre>
                      </details>
                    )}
                  </>
                );
              })()
            ) : (
              <span className="muted">Not yet enriched</span>
            )}
          </div>
          <p style={{ margin: "0 0 0.35rem" }}>
            <strong>MITRE ATT&amp;CK:</strong>{" "}
            {detail.mitre_techniques.length > 0 ? (
              detail.mitre_techniques.map((t) => (
                <span key={t.technique_id} className="badge badge-ok" style={{ marginRight: "0.4rem" }}>
                  {t.technique_id}: {t.name}
                </span>
              ))
            ) : (
              <span className="muted">No techniques mapped (insufficient or unconfirmed evidence).</span>
            )}
          </p>
          {mitreFeedback && (
            <>
              <p className="muted" style={{ fontSize: "0.82rem", margin: "0.35rem 0" }}>
                Catalog v{mitreFeedback.catalog_version}: {mitreFeedback.disclaimer}
              </p>
              {mitreFeedback.unmapped_alerts.length > 0 && (
                <ul className="muted" style={{ fontSize: "0.85rem" }}>
                  {mitreFeedback.unmapped_alerts.map((u) => (
                    <li key={u.alert_id}>
                      <code>{u.detector_name}</code>: {u.reason}
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
        </div>
      </div>

      <div className="subcard" style={{ marginTop: "1rem" }}>
        <h3 className="section-title">Linked Alerts ({detail.alerts.length})</h3>
        {detail.alerts.length === 0 ? (
          <p className="muted">No alerts linked.</p>
        ) : (
          <ul className="compact-list">
            {detail.alerts.map((a) => (
              <li key={a.id}>
                <code>{a.detector_type}/{a.detector_name}</code> — {a.title} (
                <span className={`badge badge-sev-${a.severity}`}>{a.severity}</span>, conf=
                {a.confidence})
              </li>
            ))}
          </ul>
        )}
      </div>

      <form className="subcard" style={{ marginTop: "1rem" }} onSubmit={(e) => void handleSaveTriage(e)}>
        <h3 className="section-title">Analyst Triage</h3>
        <div className="triage-row">
          <label className="filter-label">
            Status
            <select
              value={triageStatus}
              onChange={(e) => setTriageStatus(e.target.value as IncidentStatus)}
            >
              <option value="new">new</option>
              <option value="investigating">investigating</option>
              <option value="resolved">resolved</option>
              <option value="false_positive">false_positive</option>
            </select>
          </label>
          <label className="filter-label" style={{ flex: 1 }}>
            Analyst Notes ({analystNotes.length}/4000)
            <textarea
              rows={2}
              value={analystNotes}
              maxLength={4000}
              onChange={(e) => setAnalystNotes(e.target.value)}
              placeholder="Document investigation findings..."
            />
          </label>
          <button type="submit" disabled={savingTriage}>
            {savingTriage ? "Saving..." : "Save Triage"}
          </button>
        </div>
      </form>

      <div className="subcard" style={{ marginTop: "1rem" }}>
        <h3 className="section-title">AI SOC Copilot (Single-Turn Grounded Query)</h3>
        <p className="muted" style={{ margin: "0 0 0.5rem", fontSize: "0.85rem" }}>
          Answers are generated per request from retrieved SentinelAI records and curated playbooks
          (chat history is not persisted).
        </p>
        <form className="triage-row" onSubmit={(e) => void handleAskCopilot(e)}>
          <label className="filter-label" style={{ flex: 1 }}>
            Question
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              minLength={3}
              maxLength={1000}
              required
            />
          </label>
          <button type="submit" disabled={askingCopilot}>
            {askingCopilot ? "Analyzing..." : "Ask Copilot"}
          </button>
        </form>

        {copilotResp && (
          <div style={{ marginTop: "0.85rem" }}>
            <p style={{ margin: "0 0 0.4rem" }}>
              <span className="badge badge-planned">Provider: {copilotResp.provider_used}</span>{" "}
              {copilotResp.insufficient_evidence && (
                <span className="badge badge-warn">Insufficient Evidence Flagged</span>
              )}
            </p>
            {copilotResp.warnings.length > 0 && (
              <p className="info-box" role="status">
                {copilotResp.warnings.join(" | ")}
              </p>
            )}
            <pre className="copilot-answer">{copilotResp.answer}</pre>
            <details style={{ marginTop: "0.5rem" }}>
              <summary style={{ cursor: "pointer" }}>
                Verified Citations ({copilotResp.citations.length})
              </summary>
              <ul style={{ fontSize: "0.85rem" }}>
                {copilotResp.citations.map((c, idx) => (
                  <li key={`${c.record_id}-${c.field}-${idx}`}>
                    <code>{c.record_type}</code> <code>{c.record_id}</code> ({c.field}): {c.detail}
                  </li>
                ))}
              </ul>
            </details>
          </div>
        )}
      </div>
    </section>
  );
}
