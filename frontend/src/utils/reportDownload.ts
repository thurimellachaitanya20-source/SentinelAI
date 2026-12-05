export type ReportFormat = "markdown" | "json";

export interface ReportDownloadResult {
  blob: Blob;
  filename: string;
}

export async function fetchIncidentReport(
  baseUrl: string,
  incidentId: string,
  format: ReportFormat,
  fetchFn: typeof fetch = fetch
): Promise<ReportDownloadResult> {
  const cleanBase = baseUrl.replace(/\/$/, "");
  const resp = await fetchFn(`${cleanBase}/api/v1/incidents/${incidentId}/report?format=${format}`);

  if (!resp.ok) {
    let detail = `Failed to download report (HTTP ${resp.status})`;
    try {
      const errBody = (await resp.json()) as { detail?: unknown };
      if (typeof errBody?.detail === "string" && errBody.detail.trim()) {
        detail = errBody.detail;
      }
    } catch {
      // keep default HTTP status message
    }
    throw new Error(detail);
  }

  const disposition = resp.headers.get("Content-Disposition") ?? "";
  const match = disposition.match(/filename="?([^"]+)"?/i);
  const fallbackExt = format === "markdown" ? "md" : "json";
  const filename = match?.[1] || `incident-${incidentId}.${fallbackExt}`;

  const blob = await resp.blob();
  return { blob, filename };
}
