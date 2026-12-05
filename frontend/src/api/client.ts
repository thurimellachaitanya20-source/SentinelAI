import type {
  AlertDetail,
  AlertDisposition,
  AlertReviewRequest,
  AlertSeverity,
  CopilotResponse,
  CorrelateResponse,
  DashboardSummary,
  DetectRunResponse,
  DetectorType,
  EnrichResponse,
  HealthResponse,
  IncidentDetail,
  IncidentItem,
  IncidentStatus,
  IngestUploadResponse,
  MitreResponse,
  ModelMetadata,
  PaginatedAlerts,
  PaginatedBatches,
  PaginatedEvents,
  PaginatedIncidents,
  SourceType,
} from "../types/api";
import { buildAlertsQuery, buildBatchesQuery, buildEventsQuery } from "../utils/queryParams";
import { fetchIncidentReport, type ReportFormat } from "../utils/reportDownload";

export const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.replace(/\/$/, "") || "http://localhost:8000";

const REQUEST_TIMEOUT_MS = 15000;

async function fetchWithTimeout(input: string, init?: RequestInit): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    return await fetch(input, { ...init, signal: init?.signal ?? controller.signal });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new Error("Request timed out waiting for backend response.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetchWithTimeout(`${API_BASE_URL}${path}`, init);
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const errBody = await resp.json();
      if (errBody?.detail) {
        detail = typeof errBody.detail === "string" ? errBody.detail : JSON.stringify(errBody.detail);
      }
    } catch {
      // keep status text
    }
    throw new Error(detail);
  }
  return (await resp.json()) as T;
}

export const api = {
  getHealth: async (): Promise<HealthResponse> => {
    const resp = await fetchWithTimeout(`${API_BASE_URL}/health`);
    const text = await resp.text();
    try {
      const parsed = JSON.parse(text) as HealthResponse;
      if (!parsed || typeof parsed.status !== "string" || typeof parsed.database !== "string") {
        throw new Error(`Unexpected health payload (HTTP ${resp.status})`);
      }
      return parsed;
    } catch {
      throw new Error(`Non-JSON health response (HTTP ${resp.status})`);
    }
  },

  getSummary: () => requestJson<DashboardSummary>("/api/v1/dashboard/summary"),

  getModelMetadata: () => requestJson<ModelMetadata>("/api/v1/detect/model"),

  listIncidents: (params: { status?: IncidentStatus | ""; severity?: AlertSeverity | ""; limit?: number; offset?: number }) => {
    const q = new URLSearchParams();
    q.set("limit", String(params.limit ?? 50));
    q.set("offset", String(params.offset ?? 0));
    if (params.status) q.set("status", params.status);
    if (params.severity) q.set("severity", params.severity);
    return requestJson<PaginatedIncidents>(`/api/v1/incidents?${q.toString()}`);
  },

  getIncidentDetail: (id: string) => requestJson<IncidentDetail>(`/api/v1/incidents/${id}`),

  updateIncident: (id: string, payload: { status?: IncidentStatus; analyst_notes?: string }) =>
    requestJson<IncidentItem>(`/api/v1/incidents/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  enrichIncident: (id: string) =>
    requestJson<EnrichResponse>(`/api/v1/incidents/${id}/enrich`, { method: "POST" }),

  mapMitre: (id: string) =>
    requestJson<MitreResponse>(`/api/v1/incidents/${id}/mitre`, { method: "POST" }),

  askCopilot: (id: string, question: string) =>
    requestJson<CopilotResponse>(`/api/v1/incidents/${id}/copilot`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question }),
    }),

  downloadReport: (id: string, format: ReportFormat) =>
    fetchIncidentReport(API_BASE_URL, id, format),

  listAlerts: (params: {
    detector_type?: DetectorType | "";
    severity?: AlertSeverity | "";
    disposition?: AlertDisposition | "";
    limit?: number;
    offset?: number;
  }) => requestJson<PaginatedAlerts>(`/api/v1/alerts?${buildAlertsQuery(params)}`),

  getAlertDetail: (id: string) => requestJson<AlertDetail>(`/api/v1/alerts/${id}`),

  reviewAlert: (id: string, payload: AlertReviewRequest) =>
    requestJson<AlertDetail>(`/api/v1/alerts/${id}/review`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  listBatches: (params: { source_type?: SourceType | ""; limit?: number; offset?: number }) =>
    requestJson<PaginatedBatches>(`/api/v1/ingest/batches?${buildBatchesQuery(params)}`),

  listEvents: (params: {
    source_type?: SourceType | "";
    batch_id?: string;
    limit?: number;
    offset?: number;
  }) => requestJson<PaginatedEvents>(`/api/v1/events?${buildEventsQuery(params)}`),

  uploadLogFile: (file: File, sourceType: SourceType, sourceName?: string) => {
    const form = new FormData();
    form.append("file", file);
    form.append("source_type", sourceType);
    if (sourceName && sourceName.trim()) {
      form.append("source_name", sourceName.trim());
    }
    return requestJson<IngestUploadResponse>("/api/v1/ingest/upload", {
      method: "POST",
      body: form,
    });
  },

  runDetection: (batchId?: string | null) =>
    requestJson<DetectRunResponse>("/api/v1/detect/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ batch_id: batchId || null, run_ml: true, run_rules: true }),
    }),

  runCorrelation: (batchId?: string | null) =>
    requestJson<CorrelateResponse>("/api/v1/incidents/correlate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ batch_id: batchId || null }),
    }),
};
