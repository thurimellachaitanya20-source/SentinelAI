from datetime import datetime, timezone
from uuid import uuid4

from app.db.models import Alert, Incident, NormalizedEvent
from app.db.session import get_db
from app.main import app


class InMemoryReportingDB:
    """Isolated in-memory session stub for Phase 6A summary & report tests."""

    def __init__(
        self,
        incident: Incident | None,
        alerts: list[Alert],
        events: list[NormalizedEvent],
    ) -> None:
        self.incident = incident
        self.alerts = alerts
        self.events = events

    def scalar(self, stmt):
        text_sql = str(stmt)
        if "count(*)" in text_sql.lower():
            if "ingestion_batches" in text_sql:
                return 2
            if "normalized_events" in text_sql:
                return len(self.events)
            if "alerts" in text_sql:
                return len(self.alerts)
            if "incidents" in text_sql:
                return 1 if self.incident is not None else 0
        if "FROM incidents" in text_sql:
            return self.incident
        return None

    def execute(self, stmt):
        text_sql = str(stmt)
        if "alerts.severity" in text_sql:
            counts: dict[str, int] = {}
            for a in self.alerts:
                counts[a.severity] = counts.get(a.severity, 0) + 1
            rows = list(counts.items())
        elif "alerts.detector_type" in text_sql:
            counts = {}
            for a in self.alerts:
                counts[a.detector_type] = counts.get(a.detector_type, 0) + 1
            rows = list(counts.items())
        elif "alerts.disposition" in text_sql:
            counts = {}
            for a in self.alerts:
                disp = a.disposition or "needs_review"
                counts[disp] = counts.get(disp, 0) + 1
            rows = list(counts.items())
        elif "incidents.status" in text_sql:
            rows = [(self.incident.status, 1)] if self.incident else []
        elif "incidents.severity" in text_sql:
            rows = [(self.incident.severity, 1)] if self.incident else []
        else:
            rows = []

        class _ExecResult:
            def __init__(self, data):
                self._data = data

            def all(self):
                return self._data

        return _ExecResult(rows)

    def scalars(self, stmt):
        text_sql = str(stmt)
        if "FROM alerts" in text_sql:
            rows = list(self.alerts)
        elif "FROM normalized_events" in text_sql:
            rows = list(self.events)
        else:
            rows = []

        class _ScalarResult:
            def __init__(self, data):
                self._data = data

            def all(self):
                return self._data

        return _ScalarResult(rows)


def _sample_incident_bundle(*, with_ti: bool = False):
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    ev = NormalizedEvent(
        id=uuid4(),
        batch_id=uuid4(),
        timestamp=now,
        source_type="auth",
        source_name="synthetic",
        src_ip="203.0.113.10",
        src_port=50000,
        dst_ip="10.0.0.10",
        dst_port=22,
        protocol="SSH",
        username="admin",
        hostname="web-srv-01",
        event_action="login_failed",
        outcome="failure",
        ml_features=None,
        raw_log="{}",
        created_at=now,
    )
    alert = Alert(
        id=uuid4(),
        dedup_key=f"rule_auth:TEST:{ev.id}",
        batch_id=ev.batch_id,
        event_id=ev.id,
        detector_type="rule_auth",
        detector_name="RULE_AUTH_PRIVILEGED_FAILURE",
        title="Privileged login failure",
        description="Test alert",
        severity="medium",
        confidence=1.0,
        evidence={"event_ids": [str(ev.id)]},
        disposition="needs_review",
        created_at=now,
    )
    ti_summary = (
        {
            "indicator": "203.0.113.10",
            "reputation": "malicious",
            "source": "local_synthetic_feed",
            "is_synthetic_test": True,
        }
        if with_ti
        else None
    )
    inc = Incident(
        id=uuid4(),
        dedup_key=f"inc:{ev.id}",
        entity_key="ip:203.0.113.10",
        title="Correlated activity from 203.0.113.10",
        status="investigating",
        severity="medium",
        risk_score=61 if with_ti else 41,
        risk_breakdown={"severity_points": 20, "volume_points": 6, "confidence_points": 15, "ti_bonus_points": 20 if with_ti else 0, "clamped_score": 61 if with_ti else 41},
        primary_src_ip="203.0.113.10",
        primary_username="admin",
        alert_count=1,
        first_seen=now,
        last_seen=now,
        analyst_notes="Verified synthetic test case.",
        mitre_tactics=[],
        mitre_techniques=[],
        threat_intel_summary=ti_summary,
        created_at=now,
        updated_at=now,
    )
    return inc, alert, ev


def test_dashboard_summary_exact_aggregates(client):
    inc, alert, ev = _sample_incident_bundle()
    db = InMemoryReportingDB(inc, [alert], [ev])
    app.dependency_overrides[get_db] = lambda: db

    resp = client.get("/api/v1/dashboard/summary")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_batches"] == 2
    assert body["total_events"] == 1
    assert body["total_alerts"] == 1
    assert body["total_incidents"] == 1
    assert body["alerts_by_severity"] == {"medium": 1}
    assert body["alerts_by_detector_type"] == {"rule_auth": 1}
    assert body["alerts_by_disposition"] == {
        "needs_review": 1,
        "true_positive": 0,
        "false_positive": 0,
    }
    assert body["incidents_by_status"] == {"investigating": 1}


def test_report_json_and_markdown_with_missing_ti_and_mitre(client):
    inc, alert, ev = _sample_incident_bundle(with_ti=False)
    db = InMemoryReportingDB(inc, [alert], [ev])
    app.dependency_overrides[get_db] = lambda: db

    r_json = client.get(f"/api/v1/incidents/{inc.id}/report?format=json")
    assert r_json.status_code == 200
    assert r_json.headers["content-type"].startswith("application/json")
    body = r_json.json()
    assert body["threat_intelligence"]["enriched"] is False
    assert body["threat_intelligence"]["status"] == "Not yet enriched"
    assert body["mitre_context"]["mapped"] is False
    assert body["observed_facts"]["alert_count"] == 1
    assert body["observed_facts"]["linked_event_count"] == 1

    r_md = client.get(f"/api/v1/incidents/{inc.id}/report?format=markdown")
    assert r_md.status_code == 200
    assert r_md.headers["content-type"].startswith("text/markdown")
    md_text = r_md.text
    assert "# SentinelAI Incident Investigation Report" in md_text
    assert "Not yet enriched" in md_text
    assert "No MITRE ATT&CK techniques mapped" in md_text
    assert "Verified synthetic test case." in md_text


def test_report_includes_synthetic_ti_disclaimer_and_validates_errors(client):
    inc, alert, ev = _sample_incident_bundle(with_ti=True)
    db = InMemoryReportingDB(inc, [alert], [ev])
    app.dependency_overrides[get_db] = lambda: db

    r_json = client.get(f"/api/v1/incidents/{inc.id}/report?format=json")
    assert r_json.status_code == 200
    assert any("RFC 5737 synthetic test indicator" in d for d in r_json.json()["limitations_and_disclaimers"])

    # Invalid format -> 422
    r_bad_fmt = client.get(f"/api/v1/incidents/{inc.id}/report?format=pdf")
    assert r_bad_fmt.status_code == 422

    # Unknown incident -> 404
    db_empty = InMemoryReportingDB(None, [], [])
    app.dependency_overrides[get_db] = lambda: db_empty
    r_404 = client.get(f"/api/v1/incidents/{uuid4()}/report?format=json")
    assert r_404.status_code == 404
