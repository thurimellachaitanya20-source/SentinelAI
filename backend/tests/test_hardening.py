from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.exc import OperationalError

from app.config import Settings
from app.db.models import Incident
from app.db.session import get_db
from app.main import app
from tests.test_e2e_pipeline import InMemoryE2EDB

DEMO_SCENARIO_PATH = (
    Path(__file__).resolve().parents[2] / "data" / "synthetic" / "demo_attack_scenario.jsonl"
)


class FailingReadDB:
    """Stub DB that raises OperationalError with fake credentials to verify safe error handling."""

    def scalar(self, stmt):
        raise OperationalError(
            "SELECT * FROM incidents",
            {},
            Exception("password authentication failed for user postgres:supersecret"),
        )


class FailingPatchDB:
    """Stub DB that returns an incident on select, then fails on commit to test rollback."""

    def __init__(self, incident: Incident) -> None:
        self.incident = incident
        self.rolled_back = False

    def scalar(self, stmt):
        return self.incident

    def commit(self) -> None:
        raise OperationalError("UPDATE incidents", {}, Exception("connection lost"))

    def refresh(self, obj) -> None:
        return None

    def rollback(self) -> None:
        self.rolled_back = True


def test_sqlalchemy_error_returns_safe_503_without_leaking_secrets():
    app.dependency_overrides[get_db] = lambda: FailingReadDB()
    try:
        with TestClient(app, raise_server_exceptions=False) as c:
            resp = c.get("/api/v1/incidents")
        assert resp.status_code == 503
        body_text = resp.text
        assert resp.json() == {"detail": "Database service temporarily unavailable."}
        assert "supersecret" not in body_text
        assert "SELECT" not in body_text
    finally:
        app.dependency_overrides.clear()


def test_patch_incident_rolls_back_on_db_error(client):
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    inc = Incident(
        id=uuid4(),
        dedup_key=f"inc:{uuid4()}",
        entity_key="ip:203.0.113.10",
        title="Test",
        status="new",
        severity="high",
        risk_score=50,
        risk_breakdown={},
        primary_src_ip="203.0.113.10",
        primary_username="admin",
        alert_count=1,
        first_seen=now,
        last_seen=now,
        mitre_tactics=[],
        mitre_techniques=[],
        threat_intel_summary=None,
        created_at=now,
        updated_at=now,
    )
    db = FailingPatchDB(inc)
    app.dependency_overrides[get_db] = lambda: db

    resp = client.patch(f"/api/v1/incidents/{inc.id}", json={"status": "investigating"})
    assert resp.status_code == 503
    assert db.rolled_back is True
    assert "connection lost" not in resp.text


def test_cors_least_privilege_methods_and_origin(client):
    ok_preflight = client.options(
        "/api/v1/incidents",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "PATCH",
        },
    )
    assert ok_preflight.status_code == 200
    assert ok_preflight.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert "PATCH" in ok_preflight.headers.get("access-control-allow-methods", "")

    bad_preflight = client.options(
        "/api/v1/incidents",
        headers={
            "Origin": "http://evil.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert "access-control-allow-origin" not in bad_preflight.headers


def test_config_validation_rejects_out_of_range_values():
    with pytest.raises(ValidationError):
        Settings(ml_confidence_threshold=1.5)
    with pytest.raises(ValidationError):
        Settings(ti_cache_ttl_hours=0)
    with pytest.raises(ValidationError):
        Settings(ti_request_timeout_seconds=0.0)


def test_missing_ml_model_warning_does_not_leak_filesystem_paths(client):
    from app.services.detection import service as detect_service

    db = InMemoryE2EDB()
    app.dependency_overrides[get_db] = lambda: db

    orig_detector = detect_service.NidsMLDetector
    detect_service.NidsMLDetector = lambda: orig_detector(
        model_path=r"C:\secret\internal\path\nids_rf_v1.joblib"
    )
    try:
        resp = client.post("/api/v1/detect/run", json={})
    finally:
        detect_service.NidsMLDetector = orig_detector

    assert resp.status_code == 200
    warnings = resp.json()["warnings"]
    assert warnings == ["ML model artifact is unavailable."]
    assert "C:\\secret" not in str(warnings)


def test_demo_attack_scenario_file_isolated_e2e_verified(client):
    assert DEMO_SCENARIO_PATH.exists()
    db = InMemoryE2EDB()
    app.dependency_overrides[get_db] = lambda: db

    with DEMO_SCENARIO_PATH.open("rb") as f:
        up = client.post(
            "/api/v1/ingest/upload",
            files={"file": ("demo_attack_scenario.jsonl", f, "application/x-ndjson")},
            data={"source_type": "auth"},
        )
    assert up.status_code == 201
    assert up.json()["parsed_records"] == 6
    batch_id = up.json()["batch_id"]

    det = client.post("/api/v1/detect/run", json={"batch_id": batch_id})
    assert det.status_code == 200
    detector_names = {a.detector_name for a in db.alerts}
    assert "RULE_AUTH_BRUTE_FORCE" in detector_names
    assert "RULE_AUTH_COMPROMISE_SUSPECTED" in detector_names

    cor = client.post("/api/v1/incidents/correlate", json={"batch_id": batch_id})
    assert cor.status_code == 200
    assert cor.json()["incidents_created"] == 1
    inc_id = db.incidents[0].id

    enr = client.post(f"/api/v1/incidents/{inc_id}/enrich")
    assert enr.status_code == 200
    assert enr.json()["reputation"] == "malicious"
    assert enr.json()["is_synthetic_test"] is True
    assert enr.json()["ti_bonus_points"] == 20

    mit = client.post(f"/api/v1/incidents/{inc_id}/mitre")
    assert mit.status_code == 200
    mapped_ids = {t["technique_id"] for t in mit.json()["mitre_techniques"]}
    assert {"T1110", "T1078"}.issubset(mapped_ids)

    cop = client.post(
        f"/api/v1/incidents/{inc_id}/copilot",
        json={"question": "Why does this incident have this risk score?"},
    )
    assert cop.status_code == 200
    assert cop.json()["provider_used"] == "local_grounded"

    rep = client.get(f"/api/v1/incidents/{inc_id}/report?format=markdown")
    assert rep.status_code == 200
    assert "203.0.113.10" in rep.text


def test_security_headers_attached_to_api_and_health_responses(client):
    db = InMemoryE2EDB()
    app.dependency_overrides[get_db] = lambda: db

    res_api = client.get("/api/v1/incidents")
    assert res_api.status_code == 200
    assert res_api.headers.get("x-content-type-options") == "nosniff"
    assert res_api.headers.get("x-frame-options") == "DENY"
    assert res_api.headers.get("referrer-policy") == "no-referrer"
    assert res_api.headers.get("cache-control") == "no-store"


def test_ingest_rejects_nul_byte_rows_per_row_and_long_filenames_clamp_source_name(client):
    db = InMemoryE2EDB()
    app.dependency_overrides[get_db] = lambda: db

    payload = (
        '{"timestamp":"2026-12-04T12:00:00Z","event_action":"login_failed","username":"alice"}\n'
        '{"timestamp":"2026-12-04T12:00:05Z","event_action":"login_failed","username":"bad\\u0000user"}\n'
    ).encode("utf-8")
    long_name = ("a" * 200) + ".jsonl"

    up = client.post(
        "/api/v1/ingest/upload",
        files={"file": (long_name, payload, "application/x-ndjson")},
        data={"source_type": "auth"},
    )
    assert up.status_code == 201
    body = up.json()
    assert body["total_records"] == 2
    assert body["parsed_records"] == 1
    assert body["failed_records"] == 1
    assert "NUL" in body["errors"][0]["error"]
    assert len(db.events) == 1
    assert len(db.events[0].source_name) == 128

    bad_src = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("ok.jsonl", payload[:86], "application/x-ndjson")},
        data={"source_type": "auth", "source_name": "s" * 129},
    )
    assert bad_src.status_code == 400


def test_schemas_reject_nul_bytes_and_whitespace_only_copilot_question(client):
    from app.schemas.copilot import CopilotRequest
    from app.schemas.detection import AlertReviewRequest
    from app.schemas.incident import IncidentUpdateRequest

    with pytest.raises(ValidationError):
        AlertReviewRequest(disposition="true_positive", analyst_rationale="bad\x00note")

    with pytest.raises(ValidationError):
        IncidentUpdateRequest(analyst_notes="bad\x00note")

    with pytest.raises(ValidationError):
        CopilotRequest(question="   ")

    with pytest.raises(ValidationError):
        CopilotRequest(question="why\x00now")


def test_markdown_report_sanitizes_untrusted_inline_injection(client):
    from tests.test_reporting import InMemoryReportingDB, _sample_incident_bundle

    inc, alert, ev = _sample_incident_bundle(with_ti=False)
    ev.username = "admin`\n# Injected Heading <script>alert(1)</script>"
    inc.analyst_notes = "Reviewed\n- [fake](https://evil.example) <img src=x>"
    db = InMemoryReportingDB(inc, [alert], [ev])
    app.dependency_overrides[get_db] = lambda: db

    rep = client.get(f"/api/v1/incidents/{inc.id}/report?format=markdown")
    assert rep.status_code == 200
    md = rep.text
    assert "<script>" not in md
    assert "<img" not in md
    assert "\n# Injected Heading" not in md


def test_demo_boundary_loopback_launch_cors_and_vite_defaults():
    from fastapi.middleware.cors import CORSMiddleware

    repo_root = Path(__file__).resolve().parents[2]
    doc_paths = [
        repo_root / "README.md",
        repo_root / "docs" / "DEMO_GUIDE.md",
        repo_root / "docs" / "DEMO_REHEARSAL.md",
        repo_root / "docs" / "PRESENTATION_NOTES.md",
        repo_root / "docs" / "presentation" / "LIVE_DEMO_SCRIPT.md",
    ]
    uvicorn_lines = []
    for doc in doc_paths:
        for line in doc.read_text(encoding="utf-8").splitlines():
            if "uvicorn" in line and "app.main:app" in line:
                uvicorn_lines.append((doc.name, line.strip()))
                assert "--host 127.0.0.1" in line
                assert "0.0.0.0" not in line
    assert len(uvicorn_lines) >= 5

    default_settings = Settings(_env_file=None)
    assert default_settings.cors_origin_list == ["http://localhost:5173"]
    assert "*" not in default_settings.cors_origin_list

    cors_mw = next(m for m in app.user_middleware if m.cls is CORSMiddleware)
    assert cors_mw.kwargs["allow_credentials"] is False
    assert "*" not in cors_mw.kwargs["allow_origins"]
    assert "*" not in cors_mw.kwargs["allow_methods"]

    vite_cfg = (repo_root / "frontend" / "vite.config.ts").read_text(encoding="utf-8")
    assert "0.0.0.0" not in vite_cfg
    assert "host: true" not in vite_cfg
