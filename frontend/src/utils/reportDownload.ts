export type ReportFormat = "markdown" | "json";

export interface ReportDownloadResult {
  blob: Blob;
  filename: string;
}

const REPORT_TIMEOUT_MS = 15000;

export function sanitizeDownloadFilename(rawName: string | null | undefined, fallback: string): string {
  if (!rawName) return fallback;
  const basename = rawName.split(/[/\\]/).pop() ?? "";
  const cleaned = basename.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "");
  if (!cleaned || cleaned === "." || cleaned === "..") {
    return fallback;
  }
  return cleaned.slice(0, 128);
}

export async function fetchIncidentReport(
  baseUrl: string,
  incidentId: string,
  format: ReportFormat,
  fetchFn: typeof fetch = fetch,
  timeoutMs: number = REPORT_TIMEOUT_MS
): Promise<ReportDownloadResult> {
  const cleanBase = baseUrl.replace(/\/$/, "");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let resp: Response;
  try {
    resp = await fetchFn(`${cleanBase}/api/v1/incidents/${incidentId}/report?format=${format}`, {
      signal: controller.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new Error("Timed out waiting for report download.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }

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
  const match = disposition.match(/filename="?([^";]+)"?/i);
  const fallbackExt = format === "markdown" ? "md" : "json";
  const fallbackName = `incident-${incidentId}.${fallbackExt}`;
  const filename = sanitizeDownloadFilename(match?.[1], fallbackName);

  const blob = await resp.blob();
  return { blob, filename };
}
