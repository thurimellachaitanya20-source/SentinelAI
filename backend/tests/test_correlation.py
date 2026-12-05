from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.db.models import Alert, Incident, IncidentAlert, NormalizedEvent
from app.db.session import get_db
from app.main import app
from app.services.correlation.risk_scorer import compute_incident_risk


class InMemoryCorrelationDB:
    """Isolated in-memory session stub for Phase A correlation & incident API tests."""

    def __init__(
        self,
        alerts_with_events: list[tuple[Alert, NormalizedEvent | None]] | None = None,
    ) -> None:
        self.pairs = alerts_with_events or []
        self.incidents: list[Incident] = []
        self.links: list[IncidentAlert] = []
        self.committed = False

    def execute(self, stmt):
        text_sql = str(stmt)
        if "FROM alerts LEFT OUTER JOIN normalized_events" in text_sql:
            rows = list(self.pairs)
        elif "FROM incident_alerts JOIN alerts" in text_sql:
            alert_by_id = {a.id: a for a, _ in self.pairs}
            rows = [
                (link.incident_id, alert_by_id[link.alert_id])
                for link in self.links
                if link.alert_id in alert_by_id
            ]
        else:
            rows = []

        class _ExecResult:
            def __init__(self, data):
                self._data = data

            def all(self):
                return self._data

        return _ExecResult(rows)

    def scalar(self, stmt):
        text_sql = str(stmt)
        if "count(*)" in text_sql.lower() and "incidents" in text_sql:
            return len(self.incidents)
        if "FROM incidents" in text_sql:
            # Used for GET/PATCH by id
            for inc in self.incidents:
                if str(inc.id) in text_sql or True:
                    return inc
            return None
        return None

    def scalars(self, stmt):
        text_sql = str(stmt)
        if "SELECT incident_alerts.alert_id" in text_sql:
            rows = [link.alert_id for link in self.links]
        elif "FROM incidents" in text_sql and "status IN" in text_sql:
            rows = [inc for inc in self.incidents if inc.status in ("new", "investigating")]
        elif "FROM incidents" in text_sql:
            rows = sorted(self.incidents, key=lambda x: (-x.risk_score, x.last_seen))
        elif "FROM alerts JOIN incident_alerts" in text_sql:
            alert_by_id = {a.id: a for a, _ in self.pairs}
            rows = [alert_by_id[link.alert_id] for link in self.links if link.alert_id in alert_by_id]
        else:
            rows = []

        class _ScalarResult:
            def __init__(self, data):
                self._data = data

            def all(self):
                return self._data

        return _ScalarResult(rows)

    def add_all(self, objs) -> None:
        for obj in objs:
            if isinstance(obj, Incident):
                self.incidents.append(obj)
            elif isinstance(obj, IncidentAlert):
                self.links.append(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        self.committed = True

    def refresh(self, obj) -> None:
        return None

    def rollback(self) -> None:
        return None


def _make_pair(
    *,
    ts: datetime,
    src_ip: str | None = "192.168.1.50",
    username: str | None = "admin",
    detector_type: str = "rule_auth",
    severity: str = "high",
    confidence: float | None = 1.0,
) -> tuple[Alert, NormalizedEvent]:
    ev_id = uuid4()
    batch_id = uuid4()
    ev = NormalizedEvent(
        id=ev_id,
        batch_id=batch_id,
        timestamp=ts,
        source_type="auth" if detector_type == "rule_auth" else "nids_flow",
        source_name="synthetic",
        src_ip=src_ip,
        dst_ip="10.0.0.10",
        dst_port=22,
        protocol="SSH",
        username=username,
        hostname="web-srv-01",
        event_action="login_failed",
        outcome="failure",
        ml_features=None,
        raw_log="{}",
        created_at=ts,
    )
    alert = Alert(
        id=uuid4(),
        dedup_key=f"{detector_type}:{ev_id}",
        batch_id=batch_id,
        event_id=ev_id,
        detector_type=detector_type,
        detector_name="TEST_RULE" if detector_type == "rule_auth" else "rf_nids_v1",
        title="Synthetic test alert",
        description="Synthetic alert for Phase A testing",
        severity=severity,
        confidence=confidence,  # type: ignore[arg-type]
        evidence={"event_ids": [str(ev_id)]},
        created_at=ts,
    )
    return alert, ev


def test_risk_score_components_clamping_and_missing_values():
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    a1, _ = _make_pair(ts=t0, detector_type="rule_auth", severity="high", confidence=1.0)
    a2, _ = _make_pair(ts=t0, detector_type="ml_nids", severity="medium", confidence=0.8)

    score, highest_sev, breakdown = compute_incident_risk([a1, a2])
    expected_raw = (
        breakdown["severity_points"]
        + breakdown["volume_points"]
        + breakdown["corroboration_points"]
        + breakdown["confidence_points"]
        + breakdown["ti_bonus_points"]
    )
    assert breakdown["score_type"] == "heuristic_triage_score_not_probability"
    assert breakdown["raw_total"] == expected_raw
    assert score == max(0, min(100, expected_raw))
    assert breakdown["corroboration_points"] == 10
    assert highest_sev == "high"

    # Missing/NaN confidence and unknown severity must default safely to 0
    bad_alert, _ = _make_pair(ts=t0, severity="unknown_sev", confidence=float("nan"))
    score_bad, sev_bad, bd_bad = compute_incident_risk([bad_alert])
    assert bd_bad["severity_points"] == 0
    assert bd_bad["confidence_points"] == 0
    assert score_bad == bd_bad["volume_points"]  # 3 points for 1 alert
    assert sev_bad == "low"


def test_anchor_window_prevents_indefinite_extension(client):
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    # 0s, 450s, 900s fall in Incident 1 (anchored at t0); 901s must start Incident 2
    p1 = _make_pair(ts=t0, src_ip="192.168.1.50")
    p2 = _make_pair(ts=t0 + timedelta(seconds=450), src_ip="192.168.1.50")
    p3 = _make_pair(ts=t0 + timedelta(seconds=900), src_ip="192.168.1.50")
    p4 = _make_pair(ts=t0 + timedelta(seconds=901), src_ip="192.168.1.50")

    db = InMemoryCorrelationDB([p4, p2, p1, p3])  # out-of-order input
    app.dependency_overrides[get_db] = lambda: db

    resp = client.post("/api/v1/incidents/correlate")
    assert resp.status_code == 200
    body = resp.json()
    assert body["incidents_created"] == 2
    assert body["alerts_linked"] == 4
    assert db.incidents[0].alert_count == 3
    assert db.incidents[1].alert_count == 1

    # Second run must be idempotent (0 new incidents, 4 skipped)
    resp2 = client.post("/api/v1/incidents/correlate")
    assert resp2.status_code == 200
    body2 = resp2.json()
    assert body2["incidents_created"] == 0
    assert body2["incidents_updated"] == 0
    assert body2["already_correlated_skipped"] == 4


def test_missing_entity_alerts_are_isolated_not_merged(client):
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    p1 = _make_pair(ts=t0, src_ip=None, username=None)
    p2 = _make_pair(ts=t0 + timedelta(seconds=10), src_ip=None, username=None)

    db = InMemoryCorrelationDB([p1, p2])
    app.dependency_overrides[get_db] = lambda: db

    resp = client.post("/api/v1/incidents/correlate")
    assert resp.status_code == 200
    assert resp.json()["incidents_created"] == 2


def test_closed_incidents_do_not_absorb_new_alerts(client):
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    p1 = _make_pair(ts=t0, src_ip="10.0.0.5")
    db = InMemoryCorrelationDB([p1])
    app.dependency_overrides[get_db] = lambda: db

    r1 = client.post("/api/v1/incidents/correlate")
    assert r1.status_code == 200
    assert len(db.incidents) == 1

    # Mark incident as resolved
    db.incidents[0].status = "resolved"

    # New alert arrives 60s later from same IP -> must NOT attach to resolved incident
    p2 = _make_pair(ts=t0 + timedelta(seconds=60), src_ip="10.0.0.5")
    db.pairs.append(p2)

    r2 = client.post("/api/v1/incidents/correlate")
    assert r2.status_code == 200
    assert r2.json()["incidents_created"] == 1
    assert r2.json()["incidents_updated"] == 0
    assert len(db.incidents) == 2


def test_incident_endpoints_pagination_detail_and_patch(client):
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    p1 = _make_pair(ts=t0, src_ip="203.0.113.10")
    db = InMemoryCorrelationDB([p1])
    app.dependency_overrides[get_db] = lambda: db

    client.post("/api/v1/incidents/correlate")
    inc_id = db.incidents[0].id

    list_resp = client.get("/api/v1/incidents?limit=10&offset=0")
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1

    bad_limit = client.get("/api/v1/incidents?limit=500")
    assert bad_limit.status_code == 422

    detail_resp = client.get(f"/api/v1/incidents/{inc_id}")
    assert detail_resp.status_code == 200
    assert len(detail_resp.json()["alerts"]) == 1

    patch_resp = client.patch(
        f"/api/v1/incidents/{inc_id}",
        json={"status": "investigating", "analyst_notes": "Reviewing SSH logs"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "investigating"
    assert patch_resp.json()["analyst_notes"] == "Reviewing SSH logs"
