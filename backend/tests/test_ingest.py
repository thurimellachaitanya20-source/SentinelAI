from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from sqlalchemy.exc import OperationalError

from app.db.models import IngestionBatch, NormalizedEvent
from app.db.session import get_db
from app.main import app
from app.services.ingestion.parsers import (
    MAX_ERROR_DETAILS,
    MAX_RAW_PREVIEW_CHARS,
    MAX_RECORD_CHARS,
    MAX_RECORDS_PER_BATCH,
)
from app.services.ingestion.service import MAX_UPLOAD_BYTES, ingest_log_file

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


class FailingFlushEventsDB(InMemoryIngestDB):
    """Stub session that accepts batch flush but fails when flushing normalized events."""

    def flush(self) -> None:
        if self.events:
            raise OperationalError("INSERT INTO normalized_events", {}, Exception("write failed"))


def test_upload_rejects_excessive_record_count_and_rolls_back(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    too_many_jsonl = b"{}\n" * (MAX_RECORDS_PER_BATCH + 1)
    resp = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("many.jsonl", too_many_jsonl, "application/x-ndjson")},
        data={"source_type": "auth"},
    )
    assert resp.status_code == 400
    assert str(MAX_RECORDS_PER_BATCH) in resp.json()["detail"]
    assert db.rolled_back is True
    assert db.batches == []
    assert db.events == []

    # Verify CSV record-count limit via direct service call with bounded max_records
    import pytest
    from fastapi import HTTPException
    from app.schemas.event import SourceType

    db_csv = InMemoryIngestDB()
    csv_rows = b"timestamp,event_action\n" + (b"2026-12-04T10:00:00Z,login_failed\n" * 6)
    with pytest.raises(HTTPException) as exc_info:
        ingest_log_file(
            db_csv,
            filename="many.csv",
            content=csv_rows,
            source_type=SourceType.AUTH,
            max_records=5,
        )
    assert exc_info.value.status_code == 400
    assert db_csv.rolled_back is True
    assert db_csv.batches == []


def test_upload_rejects_oversized_individual_record_in_jsonl_and_csv(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    oversized_jsonl = (
        b'{"timestamp":"2026-12-04T10:00:00Z","event_action":"login_failed","username":"alice"}\n'
        + b'{"timestamp":"2026-12-04T10:00:01Z","event_action":"login_failed","raw_log":"'
        + (b"A" * (MAX_RECORD_CHARS + 100))
        + b'"}\n'
    )
    resp_jsonl = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("long_line.jsonl", oversized_jsonl, "application/x-ndjson")},
        data={"source_type": "auth"},
    )
    assert resp_jsonl.status_code == 400
    assert str(MAX_RECORD_CHARS) in resp_jsonl.json()["detail"]
    assert db.rolled_back is True
    assert db.batches == []
    assert db.events == []

    db2 = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db2
    oversized_csv = (
        b"timestamp,event_action,username\n"
        b"2026-12-04T10:00:00Z,login_failed," + (b"B" * (MAX_RECORD_CHARS + 100)) + b"\n"
    )
    resp_csv = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("long_row.csv", oversized_csv, "text/csv")},
        data={"source_type": "auth"},
    )
    assert resp_csv.status_code == 400
    assert str(MAX_RECORD_CHARS) in resp_csv.json()["detail"]
    assert db2.rolled_back is True
    assert db2.batches == []


def test_upload_rejects_invalid_utf8_and_rolls_back_on_event_flush_failure(client):
    db = InMemoryIngestDB()
    app.dependency_overrides[get_db] = lambda: db

    bad_utf8 = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("bad_utf8.jsonl", b"\xff\xfe\xfd\n", "application/x-ndjson")},
        data={"source_type": "auth"},
    )
    assert bad_utf8.status_code == 400
    assert "UTF-8" in bad_utf8.json()["detail"]
    assert db.rolled_back is True
    assert db.batches == []

    db_fail = FailingFlushEventsDB()
    app.dependency_overrides[get_db] = lambda: db_fail
    valid_line = (
        b'{"timestamp":"2026-12-04T10:00:00Z","src_ip":"192.168.1.10",'
        b'"event_action":"login_failed","outcome":"failure"}\n'
    )
    fail_resp = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("valid.jsonl", valid_line, "application/x-ndjson")},
        data={"source_type": "auth"},
    )
    assert fail_resp.status_code == 500
    assert db_fail.rolled_back is True
    assert db_fail.batches == []
    assert db_fail.events == []
