export type AlertSeverity = "low" | "medium" | "high" | "critical";
export type AlertDisposition = "true_positive" | "false_positive" | "needs_review";
export type IncidentStatus = "new" | "investigating" | "resolved" | "false_positive";
export type DetectorType = "ml_nids" | "rule_auth";
export type SourceType = "nids_flow" | "auth" | "linux_sys" | "windows_sec" | "firewall";
export type EventOutcome = "success" | "failure" | "unknown";

export interface HealthResponse {
  status: "healthy" | "degraded";
  service: string;
  environment: string;
  milestone: string;
  database: "connected" | "unavailable";
  detail?: string | null;
}

export interface DashboardSummary {
  total_batches: number;
  total_events: number;
  total_alerts: number;
  total_incidents: number;
  alerts_by_severity: Record<string, number>;
  alerts_by_detector_type: Record<string, number>;
  alerts_by_disposition: Record<string, number>;
  incidents_by_status: Record<string, number>;
  incidents_by_severity: Record<string, number>;
}

export interface AlertItem {
  id: string;
  dedup_key: string;
  batch_id: string | null;
  event_id: string | null;
  detector_type: DetectorType;
  detector_name: string;
  title: string;
  description: string;
  severity: AlertSeverity;
  confidence: number;
  evidence: Record<string, unknown>;
  disposition: AlertDisposition;
  analyst_rationale: string | null;
  reviewed_at: string | null;
  created_at: string;
}

export interface AlertReviewHistoryItem {
  id: string;
  alert_id: string;
  previous_disposition: AlertDisposition;
  new_disposition: AlertDisposition;
  previous_rationale: string | null;
  new_rationale: string | null;
  changed_at: string;
}

export interface AlertDetail extends AlertItem {
  review_history: AlertReviewHistoryItem[];
}

export interface AlertReviewRequest {
  disposition: AlertDisposition;
  analyst_rationale: string | null;
}

export interface PaginatedAlerts {
  items: AlertItem[];
  total: number;
  limit: number;
  offset: number;
  disposition_counts: Record<AlertDisposition, number>;
}

export interface MitreTechnique {
  technique_id: string;
  name: string;
  tactic: string;
  context_status: string;
  observed_evidence: Record<string, unknown>;
  rationale: string;
  limitations: string;
}

export interface IncidentItem {
  id: string;
  dedup_key: string;
  entity_key: string;
  title: string;
  status: IncidentStatus;
  severity: AlertSeverity;
  risk_score: number;
  risk_breakdown: Record<string, unknown>;
  primary_src_ip: string | null;
  primary_username: string | null;
  alert_count: number;
  first_seen: string;
  last_seen: string;
  analyst_notes: string | null;
  mitre_tactics: string[];
  mitre_techniques: MitreTechnique[];
  threat_intel_summary: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends IncidentItem {
  alerts: AlertItem[];
}

export interface PaginatedIncidents {
  items: IncidentItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface EnrichResponse {
  incident_id: string;
  indicator: string | null;
  reputation: string;
  confidence_score: number;
  source: string;
  is_synthetic_test: boolean;
  cache_hit: boolean;
  ti_bonus_points: number;
  risk_score: number;
  risk_breakdown: Record<string, unknown>;
  warnings: string[];
}

export interface MitreResponse {
  incident_id: string;
  catalog_version: string;
  disclaimer: string;
  mitre_tactics: string[];
  mitre_techniques: MitreTechnique[];
  unmapped_alerts: Array<{ alert_id: string; detector_name: string; reason: string }>;
}

export interface CopilotCitation {
  record_type: "incident" | "alert" | "event" | "playbook";
  record_id: string;
  field: string;
  detail: string;
}

export interface CopilotResponse {
  incident_id: string;
  question: string;
  provider_used: "local_grounded" | "gemini";
  answer: string;
  observed_evidence_summary: string[];
  citations: CopilotCitation[];
  insufficient_evidence: boolean;
  warnings: string[];
}

export interface IngestUploadResponse {
  batch_id: string;
  filename: string;
  source_type: SourceType;
  total_records: number;
  parsed_records: number;
  failed_records: number;
  errors: Array<{ line_number: number; error: string; raw_preview: string }>;
}

export interface DetectRunResponse {
  batch_id: string | null;
  events_evaluated: number;
  ml_alerts_created: number;
  rule_alerts_created: number;
  duplicates_skipped: number;
  skipped_events: number;
  ml_status: "loaded" | "unavailable" | "disabled";
  warnings: string[];
}

export interface CorrelateResponse {
  batch_id: string | null;
  alerts_evaluated: number;
  incidents_created: number;
  incidents_updated: number;
  alerts_linked: number;
  already_correlated_skipped: number;
}

export interface IngestionBatchItem {
  id: string;
  filename: string;
  source_type: SourceType;
  total_records: number;
  parsed_records: number;
  failed_records: number;
  created_at: string;
}

export interface PaginatedBatches {
  items: IngestionBatchItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface NormalizedEventItem {
  id: string;
  batch_id: string | null;
  timestamp: string;
  source_type: SourceType;
  source_name: string;
  src_ip: string | null;
  src_port: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  protocol: string | null;
  username: string | null;
  hostname: string | null;
  event_action: string;
  outcome: EventOutcome;
  ml_features: Record<string, number> | null;
  raw_log: Record<string, unknown> | string;
  created_at: string;
}

export interface PaginatedEvents {
  items: NormalizedEventItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface ModelMetadata {
  model_name: string;
  status: "loaded" | "unavailable";
  training_data_origin: string;
  duration_unit: string;
  expected_features: string[];
  feature_count: number;
  confidence_threshold: number;
  schema_verified: boolean;
  experimental_cicids2017_integrated: boolean;
  warning: string | null;
  note: string;
}
