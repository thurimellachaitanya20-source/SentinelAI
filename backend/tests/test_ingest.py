from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from sqlalchemy.exc import OperationalError

from app.db.models import IngestionBatch, NormalizedEvent
from app.db.session import get_db
from app.main import app
from app.services.ingestion.parsers import MAX_ERROR_DETAILS, MAX_RAW_PREVIEW_CHARS
from app.services.ingestion.service import MAX_UPLOAD_BYTES

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "data" / "synthetic"


class InMemoryIngestDB:
    """Isolated in-memory session stub for M2 ingestion and read endpoint tests."""

    def __init__(self) -> None:
        self.batches: list[IngestionBatch] = []
        self.events: list[NormalizedEvent] = []
        self.committed = False
        self.rolled_back = False

    def add(self, obj) -> None:
        if isinstance(obj, IngestionBatch):
            if obj.created_at is None:
                obj.created_at = datetime.now(timezone.utc)
            self.batches.append(obj)
        elif isinstance(obj, NormalizedEvent):
            if obj.id is None:
                obj.id = uuid4()
            if obj.created_at is None:
                obj.created_at = datetime.now(timezone.utc)
            self.events.append(obj)

    def add_all(self, objs) -> None:
        for obj in objs:
            self.add(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        self.committed = True

    def rollback(self) -> None:
        self.rolled_back = True
        self.batches.clear()
        self.events.clear()

    def scalar(self, stmt):
        text_sql = str(stmt)
        if "ingestion_batches" in text_sql:
            return len(self.batches)
        if "normalized_events" in text_sql:
            return len(self.events)
        return 0

    def scalars(self, stmt):
        text_sql = str(stmt)
        items = self.batches if "ingestion_batches" in text_sql else self.events

        class _Result:
            def __init__(self, rows):
                self._rows = rows

            def all(self):
                return self._rows

        return _Result(list(items))


class FailingCommitDB(InMemoryIngestDB):
    """Stub session that fails on commit to verify rollback safety."""

    def commit(self) -> None:
        raise OperationalError("COMMIT", {}, Exception("disk full"))


def test_upload_synthetic_jsonl_partial_success(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    sample_path = FIXTURES_DIR / "sample_auth.jsonl"
    with sample_path.open("rb") as f:
        response = client.post(
            "/api/v1/ingest/upload",
            files={"file": ("sample_auth.jsonl", f, "application/x-ndjson")},
            data={"source_type": "auth"},
        )

    assert response.status_code == 201
    body = response.json()
    assert body["filename"] == "sample_auth.jsonl"
    assert body["source_type"] == "auth"
    assert body["total_records"] == 6
    assert body["parsed_records"] == 4
    assert body["failed_records"] == 2
    assert len(body["errors"]) == 2
    assert db.committed is True
    assert len(db.batches) == 1
    assert len(db.events) == 4


def test_upload_synthetic_csv_nids_flow_with_ml_features(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    sample_path = FIXTURES_DIR / "sample_nids_flow.csv"
    with sample_path.open("rb") as f:
        response = client.post(
            "/api/v1/ingest/upload",
            files={"file": ("../../evil/sample_nids_flow.csv", f, "text/csv")},
            data={"source_type": "nids_flow"},
        )

    assert response.status_code == 201
    body = response.json()
    # Filename must be sanitized without path traversal
    assert body["filename"] == "sample_nids_flow.csv"
    assert body["total_records"] == 4
    assert body["parsed_records"] == 3
    assert body["failed_records"] == 1
    assert len(db.events) == 3
    assert db.events[0].ml_features == {
        "flow_duration": 1200.5,
        "total_fwd_packets": 18,
        "total_bwd_packets": 12,
    }


def test_upload_rejects_unsupported_extension(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    response = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("payload.txt", b"hello world", "text/plain")},
        data={"source_type": "auth"},
    )
    assert response.status_code == 400
    assert "Unsupported file extension" in response.json()["detail"]


def test_upload_rejects_empty_file(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    response = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("empty.jsonl", b"", "application/x-ndjson")},
        data={"source_type": "auth"},
    )
    assert response.status_code == 400
    assert "empty" in response.json()["detail"].lower()


def test_upload_rejects_file_over_10mb(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    oversized = b"x" * (MAX_UPLOAD_BYTES + 1)
    response = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("huge.jsonl", oversized, "application/x-ndjson")},
        data={"source_type": "auth"},
    )
    assert response.status_code == 413


def test_upload_caps_error_list_and_preview_length(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    long_bad_line = ('{"bad_field": "' + ("A" * 500) + '"}\n').encode("utf-8")
    payload = long_bad_line * 60

    response = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("many_errors.jsonl", payload, "application/x-ndjson")},
        data={"source_type": "auth"},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["total_records"] == 60
    assert body["parsed_records"] == 0
    assert body["failed_records"] == 60
    assert len(body["errors"]) == MAX_ERROR_DETAILS
    assert len(body["errors"][0]["raw_preview"]) <= MAX_RAW_PREVIEW_CHARS + 3


def test_upload_rolls_back_on_db_failure(client):
    db = FailingCommitDB()
    app.dependency_overrides[get_db] = lambda: db

    valid_line = (
        b'{"timestamp":"2026-12-04T10:00:00Z","src_ip":"192.168.1.10",'
        b'"event_action":"login_failed","outcome":"failure"}\n'
    )
    response = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("valid.jsonl", valid_line, "application/x-ndjson")},
        data={"source_type": "auth"},
    )
    assert response.status_code == 500
    assert db.rolled_back is True
    assert len(db.batches) == 0
    assert len(db.events) == 0


def test_read_batches_and_events_endpoints_and_pagination_limits(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    sample_path = FIXTURES_DIR / "sample_auth.jsonl"
    with sample_path.open("rb") as f:
        upload_resp = client.post(
            "/api/v1/ingest/upload",
            files={"file": ("sample_auth.jsonl", f, "application/x-ndjson")},
            data={"source_type": "auth"},
        )
    assert upload_resp.status_code == 201

    batches_resp = client.get("/api/v1/ingest/batches?limit=10&offset=0")
    assert batches_resp.status_code == 200
    batches_body = batches_resp.json()
    assert batches_body["total"] == 1
    assert batches_body["limit"] == 10
    assert len(batches_body["items"]) == 1

    events_resp = client.get("/api/v1/events?limit=10&offset=0")
    assert events_resp.status_code == 200
    events_body = events_resp.json()
    assert events_body["total"] == 4
    assert len(events_body["items"]) == 4

    # Enforce maximum pagination limit (200)
    bad_limit = client.get("/api/v1/events?limit=500")
    assert bad_limit.status_code == 422


def test_upload_strips_csv_headers_omits_non_finite_features_and_rejects_malformed_rows(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    csv_payload = (
        b" timestamp , src_ip , dst_port , event_action , flow_duration , total_fwd_packets \n"
        b"2026-12-04T10:00:00Z,203.0.113.10,443,flow_observed,Infinity,12\n"
        b"2026-12-04T10:00:01Z,203.0.113.10,443,flow_observed,15.5,20,EXTRA_COL\n"
    )
    resp_csv = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("nids_edge.csv", csv_payload, "text/csv")},
        data={"source_type": "nids_flow"},
    )
    assert resp_csv.status_code == 201
    csv_body = resp_csv.json()
    assert csv_body["total_records"] == 2
    assert csv_body["parsed_records"] == 1
    assert csv_body["failed_records"] == 1
    assert "more columns than the header" in csv_body["errors"][0]["error"]
    assert db.events[0].ml_features == {"total_fwd_packets": 12}

    jsonl_payload = (
        b'{"timestamp":"2026-12-04T10:00:00Z","event_action":"flow_observed","ml_features":{"flow_duration":NaN}}\n'
    )
    resp_jsonl = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("bad_nan.jsonl", jsonl_payload, "application/x-ndjson")},
        data={"source_type": "nids_flow"},
    )
    assert resp_jsonl.status_code == 201
    assert resp_jsonl.json()["parsed_records"] == 0
    assert resp_jsonl.json()["failed_records"] == 1
