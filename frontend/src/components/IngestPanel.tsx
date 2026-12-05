import { FormEvent, useState } from "react";
import { api } from "../api/client";
import type {
  CorrelateResponse,
  DetectRunResponse,
  IngestUploadResponse,
  ModelMetadata,
  SourceType,
} from "../types/api";
import { validateUploadFile } from "../utils/uploadValidation";

interface Props {
  modelMetadata: ModelMetadata | null;
  onPipelineComplete: () => void;
}

export default function IngestPanel({ modelMetadata, onPipelineComplete }: Props) {
  const [file, setFile] = useState<File | null>(null);
  const [sourceType, setSourceType] = useState<SourceType>("auth");
  const [sourceName, setSourceName] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [uploadRes, setUploadRes] = useState<IngestUploadResponse | null>(null);
  const [detectRes, setDetectRes] = useState<DetectRunResponse | null>(null);
  const [correlateRes, setCorrelateRes] = useState<CorrelateResponse | null>(null);

  const handleFileChange = (nextFile: File | null) => {
    setFile(nextFile);
    if (!nextFile) {
      setValidationError(null);
      return;
    }
    const check = validateUploadFile(nextFile);
    setValidationError(check.valid ? null : check.error);
  };

  const handleUploadAndRun = async (e: FormEvent) => {
    e.preventDefault();
    const check = validateUploadFile(file);
    if (!check.valid || !file) {
      setValidationError(check.error);
      return;
    }
    setValidationError(null);
    setRunning(true);
    setError(null);
    setUploadRes(null);
    setDetectRes(null);
    setCorrelateRes(null);
    try {
      const up = await api.uploadLogFile(file, sourceType, sourceName);
      setUploadRes(up);
      const det = await api.runDetection(up.batch_id);
      setDetectRes(det);
      const cor = await api.runCorrelation(up.batch_id);
      setCorrelateRes(cor);
      onPipelineComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Pipeline execution failed.");
    } finally {
      setRunning(false);
    }
  };

  return (
    <section className="card" aria-label="Log Ingestion and Pipeline">
      <h2 className="section-title">Upload Synthetic Logs &amp; Run Pipeline</h2>
      <p className="muted" style={{ marginTop: 0 }}>
        Upload a <code>.csv</code>, <code>.jsonl</code>, or <code>.ndjson</code> file (max 10 MB)
        to run Ingestion → Detection → Correlation.
      </p>

      {modelMetadata && (
        <div className="info-box" style={{ fontSize: "0.86rem" }}>
          <strong>Active NIDS ML Detector:</strong> <code>{modelMetadata.model_name}</code> (
          <code>{modelMetadata.status}</code>, origin=<code>{modelMetadata.training_data_origin}</code>
          , schema=<code>{modelMetadata.expected_features.join(", ")}</code>, duration unit=
          <code>{modelMetadata.duration_unit}</code>)
          {modelMetadata.warning && (
            <div style={{ marginTop: "0.25rem" }}>Warning: {modelMetadata.warning}</div>
          )}
        </div>
      )}

      <form className="triage-row" onSubmit={(e) => void handleUploadAndRun(e)}>
        <label className="filter-label">
          Source Type
          <select
            value={sourceType}
            onChange={(e) => setSourceType(e.target.value as SourceType)}
          >
            <option value="auth">auth</option>
            <option value="nids_flow">nids_flow</option>
            <option value="firewall">firewall</option>
            <option value="linux_sys">linux_sys</option>
            <option value="windows_sec">windows_sec</option>
          </select>
        </label>
        <label className="filter-label">
          Source Name (optional)
          <input
            type="text"
            value={sourceName}
            maxLength={128}
            placeholder="e.g. demo-auth-feed"
            onChange={(e) => setSourceName(e.target.value)}
          />
        </label>
        <label className="filter-label" style={{ flex: 1 }}>
          Log File
          <input
            type="file"
            accept=".csv,.jsonl,.ndjson"
            onChange={(e) => handleFileChange(e.target.files?.[0] ?? null)}
            required
          />
        </label>
        <button type="submit" disabled={running || !file || Boolean(validationError)}>
          {running ? "Running Pipeline..." : "Upload & Analyze"}
        </button>
      </form>

      {(validationError || error) && (
        <p className="alert-box" role="alert" style={{ marginTop: "0.75rem" }}>
          {validationError || error}
        </p>
      )}

      {(uploadRes || detectRes || correlateRes) && (
        <div className="subcard" style={{ marginTop: "1rem" }}>
          <h3 className="section-title">Pipeline Result</h3>
          {uploadRes && (
            <>
              <p>
                <strong>Ingest:</strong> batch=<code>{uploadRes.batch_id}</code>, total=
                {uploadRes.total_records}, parsed={uploadRes.parsed_records}, failed=
                {uploadRes.failed_records}
              </p>
              {uploadRes.errors.length > 0 && (
                <details style={{ marginBottom: "0.75rem" }}>
                  <summary style={{ cursor: "pointer" }}>
                    Row Validation Errors ({uploadRes.errors.length} shown
                    {uploadRes.failed_records > uploadRes.errors.length
                      ? ` of ${uploadRes.failed_records}`
                      : ""}
                    )
                  </summary>
                  <div className="table-wrap" style={{ marginTop: "0.5rem" }}>
                    <table>
                      <thead>
                        <tr>
                          <th>Line</th>
                          <th>Error</th>
                          <th>Preview</th>
                        </tr>
                      </thead>
                      <tbody>
                        {uploadRes.errors.map((errItem, idx) => (
                          <tr key={`${errItem.line_number}-${idx}`}>
                            <td>{errItem.line_number}</td>
                            <td>{errItem.error}</td>
                            <td>
                              <code>{errItem.raw_preview}</code>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </details>
              )}
            </>
          )}
          {detectRes && (
            <>
              <p>
                <strong>Detect:</strong> evaluated={detectRes.events_evaluated}, ml_alerts=
                {detectRes.ml_alerts_created}, rule_alerts={detectRes.rule_alerts_created},
                duplicates_skipped={detectRes.duplicates_skipped}, skipped_events=
                {detectRes.skipped_events}, ml_status=<code>{detectRes.ml_status}</code>
              </p>
              {detectRes.warnings.length > 0 && (
                <p className="info-box" role="status">
                  Detection warnings: {detectRes.warnings.join(" | ")}
                </p>
              )}
            </>
          )}
          {correlateRes && (
            <p style={{ marginBottom: 0 }}>
              <strong>Correlate:</strong> incidents_created={correlateRes.incidents_created},
              incidents_updated={correlateRes.incidents_updated}, alerts_linked=
              {correlateRes.alerts_linked}, already_correlated_skipped=
              {correlateRes.already_correlated_skipped}
            </p>
          )}
        </div>
      )}
    </section>
  );
}
