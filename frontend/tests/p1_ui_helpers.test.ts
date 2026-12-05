import test from "node:test";
import assert from "node:assert/strict";

import { getPaginationState } from "../src/utils/pagination.ts";
import { buildAlertsQuery, buildBatchesQuery, buildEventsQuery } from "../src/utils/queryParams.ts";
import { fetchIncidentReport, sanitizeDownloadFilename } from "../src/utils/reportDownload.ts";
import { MAX_UPLOAD_BYTES, validateUploadFile } from "../src/utils/uploadValidation.ts";
import { MAX_ALERT_RATIONALE_LENGTH, validateAlertReview } from "../src/utils/alertReview.ts";

test("getPaginationState handles empty list and disables Next/Previous", () => {
  const state = getPaginationState(0, 50, 0, 0);
  assert.equal(state.hasPrevious, false);
  assert.equal(state.hasNext, false);
  assert.equal(state.currentPage, 1);
  assert.equal(state.totalPages, 1);
  assert.equal(state.rangeLabel, "0 of 0");
});

test("getPaginationState handles first, middle, final, and empty out-of-range pages", () => {
  const page1 = getPaginationState(0, 50, 120, 50);
  assert.equal(page1.hasPrevious, false);
  assert.equal(page1.hasNext, true);
  assert.equal(page1.nextOffset, 50);
  assert.equal(page1.currentPage, 1);
  assert.equal(page1.totalPages, 3);
  assert.equal(page1.rangeLabel, "1-50 of 120");

  const page2 = getPaginationState(50, 50, 120, 50);
  assert.equal(page2.hasPrevious, true);
  assert.equal(page2.hasNext, true);
  assert.equal(page2.previousOffset, 0);
  assert.equal(page2.nextOffset, 100);
  assert.equal(page2.currentPage, 2);
  assert.equal(page2.rangeLabel, "51-100 of 120");

  const page3 = getPaginationState(100, 50, 120, 20);
  assert.equal(page3.hasPrevious, true);
  assert.equal(page3.hasNext, false);
  assert.equal(page3.previousOffset, 50);
  assert.equal(page3.currentPage, 3);
  assert.equal(page3.rangeLabel, "101-120 of 120");

  const emptyOffset = getPaginationState(100, 50, 50, 0);
  assert.equal(emptyOffset.hasPrevious, true);
  assert.equal(emptyOffset.hasNext, false);
  assert.equal(emptyOffset.rangeLabel, "0 of 50");
});

test("fetchIncidentReport downloads markdown and json blobs with safe filenames", async () => {
  const mockMdFetch = (async () =>
    new Response("# Report", {
      status: 200,
      headers: {
        "Content-Type": "text/markdown",
        "Content-Disposition": 'attachment; filename="incident-abc.md"',
      },
    })) as unknown as typeof fetch;

  const md = await fetchIncidentReport("http://localhost:8000/", "abc", "markdown", mockMdFetch);
  assert.equal(md.filename, "incident-abc.md");
  assert.equal(await md.blob.text(), "# Report");

  const mockJsonFetch = (async () =>
    new Response('{"ok":true}', {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })) as unknown as typeof fetch;

  const js = await fetchIncidentReport("http://localhost:8000", "abc", "json", mockJsonFetch);
  assert.equal(js.filename, "incident-abc.json");
  assert.equal(await js.blob.text(), '{"ok":true}');
});

test("fetchIncidentReport surfaces clear API and network errors", async () => {
  const mock404 = (async () =>
    new Response(JSON.stringify({ detail: "Incident not found." }), {
      status: 404,
      headers: { "Content-Type": "application/json" },
    })) as unknown as typeof fetch;

  await assert.rejects(
    () => fetchIncidentReport("http://localhost:8000", "missing", "json", mock404),
    /Incident not found\./
  );

  const mock503 = (async () =>
    new Response("Service Unavailable", { status: 503 })) as unknown as typeof fetch;

  await assert.rejects(
    () => fetchIncidentReport("http://localhost:8000", "id1", "markdown", mock503),
    /Failed to download report \(HTTP 503\)/
  );

  const mockNetworkErr = (async () => {
    throw new Error("Network connection refused");
  }) as unknown as typeof fetch;

  await assert.rejects(
    () => fetchIncidentReport("http://localhost:8000", "id1", "json", mockNetworkErr),
    /Network connection refused/
  );
});

test("buildBatchesQuery and buildEventsQuery encode supported API filters cleanly", () => {
  assert.equal(buildBatchesQuery({ limit: 50, offset: 0, source_type: "" }), "limit=50&offset=0");
  assert.equal(
    buildBatchesQuery({ limit: 25, offset: 50, source_type: "auth" }),
    "limit=25&offset=50&source_type=auth"
  );

  assert.equal(
    buildEventsQuery({ limit: 50, offset: 0, source_type: "", batch_id: "" }),
    "limit=50&offset=0"
  );
  assert.equal(
    buildEventsQuery({
      limit: 50,
      offset: 100,
      source_type: "nids_flow",
      batch_id: "c808c33b-a3f6-4758-9dc4-0993a287d073",
    }),
    "limit=50&offset=100&source_type=nids_flow&batch_id=c808c33b-a3f6-4758-9dc4-0993a287d073"
  );
});

test("validateUploadFile validates extension, non-empty content, and 10 MB limit", () => {
  assert.equal(validateUploadFile(null).valid, false);
  assert.equal(validateUploadFile({ name: "sample.csv", size: 256 }).valid, true);
  assert.equal(validateUploadFile({ name: "sample.JSONL", size: 512 }).valid, true);
  assert.equal(validateUploadFile({ name: "sample.ndjson", size: 512 }).valid, true);

  const badExt = validateUploadFile({ name: "malware.exe", size: 100 });
  assert.equal(badExt.valid, false);
  assert.match(badExt.error ?? "", /Unsupported file extension/);

  const emptyFile = validateUploadFile({ name: "empty.csv", size: 0 });
  assert.equal(emptyFile.valid, false);
  assert.match(emptyFile.error ?? "", /empty/);

  const tooLarge = validateUploadFile({ name: "huge.jsonl", size: MAX_UPLOAD_BYTES + 1 });
  assert.equal(tooLarge.valid, false);
  assert.match(tooLarge.error ?? "", /10 MB/);
});

test("buildAlertsQuery and validateAlertReview handle filters and rationale rules", () => {
  assert.equal(
    buildAlertsQuery({ limit: 50, offset: 0, detector_type: "", severity: "", disposition: "" }),
    "limit=50&offset=0"
  );
  assert.equal(
    buildAlertsQuery({
      limit: 25,
      offset: 50,
      detector_type: "rule_auth",
      severity: "high",
      disposition: "true_positive",
    }),
    "limit=25&offset=50&detector_type=rule_auth&severity=high&disposition=true_positive"
  );

  // Needs review allows empty rationale
  const nr = validateAlertReview("needs_review", "   ");
  assert.equal(nr.valid, true);
  assert.equal(nr.cleanedRationale, null);

  // True/False positive require non-empty trimmed rationale
  assert.equal(validateAlertReview("true_positive", "").valid, false);
  assert.equal(validateAlertReview("false_positive", "   ").valid, false);

  const tpOk = validateAlertReview("true_positive", "  Confirmed brute force  ");
  assert.equal(tpOk.valid, true);
  assert.equal(tpOk.cleanedRationale, "Confirmed brute force");

  const tooLong = validateAlertReview("false_positive", "a".repeat(MAX_ALERT_RATIONALE_LENGTH + 1));
  assert.equal(tooLong.valid, false);
  assert.match(tooLong.error ?? "", /2000/);
});

test("sanitizeDownloadFilename prevents path traversal and unsafe report filenames", async () => {
  assert.equal(
    sanitizeDownloadFilename('../../evil<script>.md', "incident-1.md"),
    "evil_script_.md"
  );
  assert.equal(sanitizeDownloadFilename("..", "incident-1.md"), "incident-1.md");

  const mockTraversalFetch = (async () =>
    new Response("# Safe", {
      status: 200,
      headers: {
        "Content-Type": "text/markdown",
        "Content-Disposition": 'attachment; filename="../../sub/report?.md"',
      },
    })) as unknown as typeof fetch;

  const res = await fetchIncidentReport("http://localhost:8000", "inc-9", "markdown", mockTraversalFetch);
  assert.equal(res.filename, "report_.md");

  const mockTimeoutFetch = ((_input: RequestInfo | URL, init?: RequestInit) =>
    new Promise((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => {
        reject(new DOMException("Aborted", "AbortError"));
      });
    })) as unknown as typeof fetch;

  await assert.rejects(
    () => fetchIncidentReport("http://localhost:8000", "inc-9", "json", mockTimeoutFetch, 10),
    /Timed out waiting for report download\./
  );
});
