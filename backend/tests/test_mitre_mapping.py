from datetime import datetime, timezone
from uuid import uuid4

from app.db.models import Alert, Incident, NormalizedEvent
from app.db.session import get_db
from app.main import app


class InMemoryMitreDB:
    """Isolated in-memory session stub for Phase C MITRE ATT&CK mapping tests."""

    def __init__(
        self,
        incident: Incident,
        alerts: list[Alert],
        events: list[NormalizedEvent],
    ) -> None:
        self.incident = incident
        self.alerts = alerts
        self.events = events
        self.committed = False

    def scalar(self, stmt):
        text_sql = str(stmt)
        if "FROM incidents" in text_sql:
            return self.incident
        return None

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

    def commit(self) -> None:
        self.committed = True

    def rollback(self) -> None:
        return None


def _make_event(
    *,
    source_type: str = "auth",
    src_ip: str = "192.168.1.50",
    dst_port: int = 22,
    username: str | None = "admin",
    event_action: str = "login_failed",
    outcome: str = "failure",
) -> NormalizedEvent:
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    return NormalizedEvent(
        id=uuid4(),
        batch_id=uuid4(),
        timestamp=now,
        source_type=source_type,
        source_name="synthetic",
        src_ip=src_ip,
        src_port=50000,
        dst_ip="10.0.0.10",
        dst_port=dst_port,
        protocol="TCP",
        username=username,
        hostname="web-srv-01",
        event_action=event_action,
        outcome=outcome,
        ml_features=None,
        raw_log="{}",
        created_at=now,
    )


def _make_incident(status: str = "investigating", risk_score: int = 41) -> Incident:
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    return Incident(
        id=uuid4(),
        dedup_key=f"inc:test:{uuid4()}",
        entity_key="ip:192.168.1.50",
        title="Test incident",
        status=status,
        severity="high",
        risk_score=risk_score,
        risk_breakdown={"clamped_score": risk_score},
        primary_src_ip="192.168.1.50",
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


def _make_alert(
    *,
    event_id,
    detector_type: str,
    detector_name: str,
    evidence: dict | None,
) -> Alert:
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    return Alert(
        id=uuid4(),
        dedup_key=f"{detector_type}:{detector_name}:{uuid4()}",
        batch_id=uuid4(),
        event_id=event_id,
        detector_type=detector_type,
        detector_name=detector_name,
        title="Test alert",
        description="Test alert",
        severity="high",
        confidence=1.0,
        evidence=evidence,  # type: ignore[arg-type]
        created_at=now,
    )


def test_brute_force_maps_to_t1110_and_is_idempotent(client):
    fail_events = [_make_event() for _ in range(5)]
    bf_alert = _make_alert(
        event_id=fail_events[0].id,
        detector_type="rule_auth",
        detector_name="RULE_AUTH_BRUTE_FORCE",
        evidence={
            "src_ip": "192.168.1.50",
            "failure_count": 5,
            "event_ids": [str(e.id) for e in fail_events],
        },
    )
    inc = _make_incident(status="investigating", risk_score=50)
    db = InMemoryMitreDB(inc, [bf_alert], fail_events)
    app.dependency_overrides[get_db] = lambda: db

    r1 = client.post(f"/api/v1/incidents/{inc.id}/mitre")
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["mitre_tactics"] == ["Credential Access"]
    assert [t["technique_id"] for t in b1["mitre_techniques"]] == ["T1110"]
    assert b1["mitre_techniques"][0]["context_status"] == "candidate_analyst_context"
    assert inc.status == "investigating"
    assert inc.risk_score == 50

    # Repeat call must remain identical and duplicate-free
    r2 = client.post(f"/api/v1/incidents/{inc.id}/mitre")
    assert r2.status_code == 200
    assert r2.json()["mitre_techniques"] == b1["mitre_techniques"]
    assert r2.json()["mitre_tactics"] == b1["mitre_tactics"]


def test_compromise_suspected_maps_t1078_only_with_verified_success_event(client):
    fails = [_make_event() for _ in range(3)]
    success_ev = _make_event(event_action="login_success", outcome="success")
    comp_alert = _make_alert(
        event_id=success_ev.id,
        detector_type="rule_auth",
        detector_name="RULE_AUTH_COMPROMISE_SUSPECTED",
        evidence={
            "src_ip": "192.168.1.50",
            "prior_failure_count": 3,
            "event_ids": [str(e.id) for e in fails] + [str(success_ev.id)],
        },
    )
    inc = _make_incident()
    db = InMemoryMitreDB(inc, [comp_alert], fails + [success_ev])
    app.dependency_overrides[get_db] = lambda: db

    resp = client.post(f"/api/v1/incidents/{inc.id}/mitre")
    assert resp.status_code == 200
    body = resp.json()
    assert [t["technique_id"] for t in body["mitre_techniques"]] == ["T1078", "T1110"]
    assert body["mitre_tactics"] == ["Credential Access", "Initial Access"]

    # Conflicting linked event (outcome="failure" instead of "success") must NOT map T1078
    bad_success_ev = _make_event(event_action="login_success", outcome="failure")
    bad_alert = _make_alert(
        event_id=bad_success_ev.id,
        detector_type="rule_auth",
        detector_name="RULE_AUTH_COMPROMISE_SUSPECTED",
        evidence={
            "src_ip": "192.168.1.50",
            "prior_failure_count": 3,
            "event_ids": [str(e.id) for e in fails] + [str(bad_success_ev.id)],
        },
    )
    inc_bad = _make_incident()
    db_bad = InMemoryMitreDB(inc_bad, [bad_alert], fails + [bad_success_ev])
    app.dependency_overrides[get_db] = lambda: db_bad

    resp_bad = client.post(f"/api/v1/incidents/{inc_bad.id}/mitre")
    assert resp_bad.status_code == 200
    assert "T1078" not in [t["technique_id"] for t in resp_bad.json()["mitre_techniques"]]
    assert any("T1078 not mapped" in u["reason"] for u in resp_bad.json()["unmapped_alerts"])


def test_privileged_failure_alone_stays_unmapped(client):
    fail_ev = _make_event(username="admin", event_action="login_failed", outcome="failure")
    priv_alert = _make_alert(
        event_id=fail_ev.id,
        detector_type="rule_auth",
        detector_name="RULE_AUTH_PRIVILEGED_FAILURE",
        evidence={"username": "admin", "src_ip": "192.168.1.50", "event_ids": [str(fail_ev.id)]},
    )
    inc = _make_incident()
    db = InMemoryMitreDB(inc, [priv_alert], [fail_ev])
    app.dependency_overrides[get_db] = lambda: db

    resp = client.post(f"/api/v1/incidents/{inc.id}/mitre")
    assert resp.status_code == 200
    body = resp.json()
    assert body["mitre_techniques"] == []
    assert body["mitre_tactics"] == []
    assert len(body["unmapped_alerts"]) == 1
    assert "does not establish valid-account use" in body["unmapped_alerts"][0]["reason"]


def test_ml_nids_requires_three_distinct_ports_for_t1046(client):
    # 1. Single flow -> unmapped
    f1 = _make_event(source_type="nids_flow", src_ip="203.0.113.10", dst_port=4444)
    a1 = _make_alert(
        event_id=f1.id,
        detector_type="ml_nids",
        detector_name="rf_nids_v1",
        evidence={"features": {"total_fwd_packets": 900, "total_bwd_packets": 0}, "event_ids": [str(f1.id)]},
    )
    inc1 = _make_incident()
    db1 = InMemoryMitreDB(inc1, [a1], [f1])
    app.dependency_overrides[get_db] = lambda: db1

    r1 = client.post(f"/api/v1/incidents/{inc1.id}/mitre")
    assert r1.status_code == 200
    assert r1.json()["mitre_techniques"] == []
    assert "fewer than 3" in r1.json()["unmapped_alerts"][0]["reason"] or "only 1 distinct" in r1.json()["unmapped_alerts"][0]["reason"]

    # 2. Three distinct destination ports from same src_ip -> T1046
    f2 = _make_event(source_type="nids_flow", src_ip="203.0.113.10", dst_port=22)
    f3 = _make_event(source_type="nids_flow", src_ip="203.0.113.10", dst_port=80)
    a2 = _make_alert(event_id=f2.id, detector_type="ml_nids", detector_name="rf_nids_v1", evidence={"event_ids": [str(f2.id)]})
    a3 = _make_alert(event_id=f3.id, detector_type="ml_nids", detector_name="rf_nids_v1", evidence={"event_ids": [str(f3.id)]})
    inc2 = _make_incident()
    db2 = InMemoryMitreDB(inc2, [a1, a2, a3], [f1, f2, f3])
    app.dependency_overrides[get_db] = lambda: db2

    r2 = client.post(f"/api/v1/incidents/{inc2.id}/mitre")
    assert r2.status_code == 200
    assert [t["technique_id"] for t in r2.json()["mitre_techniques"]] == ["T1046"]
    assert r2.json()["mitre_techniques"][0]["observed_evidence"]["distinct_dst_ports"] == [22, 80, 4444]


def test_missing_evidence_handled_without_crashing(client):
    a_missing = _make_alert(
        event_id=None,
        detector_type="rule_auth",
        detector_name="RULE_AUTH_BRUTE_FORCE",
        evidence=None,
    )
    inc = _make_incident()
    db = InMemoryMitreDB(inc, [a_missing], [])
    app.dependency_overrides[get_db] = lambda: db

    resp = client.post(f"/api/v1/incidents/{inc.id}/mitre")
    assert resp.status_code == 200
    body = resp.json()
    assert body["mitre_techniques"] == []
    assert body["unmapped_alerts"][0]["reason"] == "Missing or malformed alert evidence."
