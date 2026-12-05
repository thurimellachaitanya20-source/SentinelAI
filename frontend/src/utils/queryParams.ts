export function buildAlertsQuery(params: {
  detector_type?: string;
  severity?: string;
  disposition?: string;
  limit?: number;
  offset?: number;
}): string {
  const q = new URLSearchParams();
  q.set("limit", String(params.limit ?? 50));
  q.set("offset", String(params.offset ?? 0));
  if (params.detector_type) q.set("detector_type", params.detector_type);
  if (params.severity) q.set("severity", params.severity);
  if (params.disposition) q.set("disposition", params.disposition);
  return q.toString();
}

export function buildBatchesQuery(params: {
  source_type?: string;
  limit?: number;
  offset?: number;
}): string {
  const q = new URLSearchParams();
  q.set("limit", String(params.limit ?? 50));
  q.set("offset", String(params.offset ?? 0));
  if (params.source_type) q.set("source_type", params.source_type);
  return q.toString();
}

export function buildEventsQuery(params: {
  source_type?: string;
  batch_id?: string;
  limit?: number;
  offset?: number;
}): string {
  const q = new URLSearchParams();
  q.set("limit", String(params.limit ?? 50));
  q.set("offset", String(params.offset ?? 0));
  if (params.source_type) q.set("source_type", params.source_type);
  if (params.batch_id) q.set("batch_id", params.batch_id);
  return q.toString();
}
