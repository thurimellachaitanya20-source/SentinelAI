"""Opt-in real PostgreSQL integration test and offline Alembic script check.

The PostgreSQL integration test runs ONLY when `SENTINELAI_TEST_DATABASE_URL`
is set to a dedicated test database (e.g., `sentinelai_test`), and explicitly
refuses to execute against `sentinelai` or `sentinelai_demo`.
"""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlparse

from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.db.session import get_db
from app.main import app


BACKEND_DIR = Path(__file__).resolve().parents[1]
SYNTHETIC_DEMO = Path(__file__).resolve().parents[2] / "data" / "synthetic" / "demo_attack_scenario.jsonl"
TEST_DB_URL = os.environ.get("SENTINELAI_TEST_DATABASE_URL", "").strip()


def test_alembic_migration_head_revision_is_consistent():
    """Verify Alembic script chain cleanly offline without connecting to PostgreSQL."""
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "app" / "db" / "migrations"))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert heads == ["0005_add_alert_review_audit"]


@pytest.mark.skipif(
    not TEST_DB_URL,
    reason="Set SENTINELAI_TEST_DATABASE_URL to a dedicated *_test PostgreSQL database to run live DB integration tests.",
)
def test_real_postgresql_pipeline_roundtrip():
    """Verify real PostgreSQL JSONB/UUID/UniqueConstraint/audit behavior on an isolated *_test DB."""
    db_name = urlparse(TEST_DB_URL.replace("postgresql+psycopg://", "postgresql://")).path.lstrip("/")
    if db_name in {"", "postgres", "sentinelai", "sentinelai_demo"} or not db_name.endswith("_test"):
        pytest.fail(
            f"Refusing to run PostgreSQL integration test against database {db_name!r}; "
            "must target a dedicated *_test database."
        )

    engine = create_engine(TEST_DB_URL, pool_pre_ping=True)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    with engine.connect() as conn:
        active_db = conn.execute(text("SELECT current_database()")).scalar()
        assert active_db == db_name
        rev = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        assert rev == "0005_add_alert_review_audit"

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            health = client.get("/health")
            assert health.status_code == 200
            assert health.json()["database"] == "connected"

            with SYNTHETIC_DEMO.open("rb") as f:
                up = client.post(
                    "/api/v1/ingest/upload",
                    files={"file": ("demo_attack_scenario.jsonl", f, "application/x-ndjson")},
                    data={"source_type": "auth"},
                )
            assert up.status_code == 201
            batch_id = up.json()["batch_id"]

            det = client.post("/api/v1/detect/run", json={"batch_id": batch_id})
            assert det.status_code == 200

            cor = client.post("/api/v1/incidents/correlate", json={"batch_id": batch_id})
            assert cor.status_code == 200

            # Verify default needs_review and alert review audit persistence in PostgreSQL
            alerts_res = client.get(f"/api/v1/alerts?batch_id={batch_id}&limit=50")
            assert alerts_res.status_code == 200
            alerts_body = alerts_res.json()
            assert len(alerts_body["items"]) >= 1
            target_alert = alerts_body["items"][0]
            target_alert_id = target_alert["id"]
            assert target_alert["disposition"] == "needs_review"

            # Capture correlated incident state before alert review
            inc_before = client.get("/api/v1/incidents?limit=10").json()["items"][0]
            inc_id = inc_before["id"]
            inc_status_before = inc_before["status"]
            inc_risk_before = inc_before["risk_score"]

            # Review transition 1: needs_review -> true_positive
            rev1 = client.patch(
                f"/api/v1/alerts/{target_alert_id}/review",
                json={
                    "disposition": "true_positive",
                    "analyst_rationale": "Verified PostgreSQL integration true positive.",
                },
            )
            assert rev1.status_code == 200
            rev1_body = rev1.json()
            assert rev1_body["disposition"] == "true_positive"
            assert rev1_body["reviewed_at"] is not None
            hist_len_after_1 = len(rev1_body["review_history"])
            assert hist_len_after_1 >= 1
            assert rev1_body["review_history"][-1]["new_disposition"] == "true_positive"

            # No-op repeat must not append a duplicate audit row
            rev_noop = client.patch(
                f"/api/v1/alerts/{target_alert_id}/review",
                json={
                    "disposition": "true_positive",
                    "analyst_rationale": "Verified PostgreSQL integration true positive.",
                },
            )
            assert rev_noop.status_code == 200
            assert len(rev_noop.json()["review_history"]) == hist_len_after_1

            # Review transition 2: back to needs_review clears reviewed_at
            rev2 = client.patch(
                f"/api/v1/alerts/{target_alert_id}/review",
                json={"disposition": "needs_review", "analyst_rationale": None},
            )
            assert rev2.status_code == 200
            assert rev2.json()["reviewed_at"] is None
            assert len(rev2.json()["review_history"]) == hist_len_after_1 + 1

            # Confirm alert review never altered correlated incident status or risk_score
            inc_after = client.get(f"/api/v1/incidents/{inc_id}").json()
            assert inc_after["status"] == inc_status_before
            assert inc_after["risk_score"] == inc_risk_before

            # Confirm disposition_counts reflects full set even with limit=1 and disposition filter
            filtered = client.get("/api/v1/alerts?disposition=false_positive&limit=1")
            assert filtered.status_code == 200
            counts = filtered.json()["disposition_counts"]
            assert sum(counts.values()) >= len(alerts_body["items"])

            # Confirm dashboard summary includes alerts_by_disposition
            summary = client.get("/api/v1/dashboard/summary")
            assert summary.status_code == 200
            assert "alerts_by_disposition" in summary.json()
            assert sum(summary.json()["alerts_by_disposition"].values()) == summary.json()["total_alerts"]
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
