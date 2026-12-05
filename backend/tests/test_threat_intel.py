from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.config import settings
from app.db.models import Alert, Incident, ThreatIntelCache
from app.db.session import get_db
from app.main import app
from app.services.enrichment import threat_intel as ti_service
from app.services.enrichment.threat_intel import is_globally_routable_public_ip


class InMemoryEnrichDB:
    """Isolated in-memory session stub for Phase B Threat-Intel enrichment tests."""

    def __init__(self, incident: Incident, alerts: list[Alert]) -> None:
        self.incident = incident
        self.alerts = alerts
        self.cache: dict[str, ThreatIntelCache] = {}
        self.committed = False

    def scalar(self, stmt):
        text_sql = str(stmt)
        if "FROM incidents" in text_sql:
            return self.incident if str(self.incident.id) in text_sql or True else None
        if "FROM threat_intel_cache" in text_sql:
            ind = self.incident.primary_src_ip
            return self.cache.get(ind) if ind else None
        return None

    def scalars(self, stmt):
        class _ScalarResult:
            def __init__(self, data):
                self._data = data

            def all(self):
                return self._data

        return _ScalarResult(list(self.alerts))

    def add(self, obj) -> None:
        if isinstance(obj, ThreatIntelCache):
            self.cache[obj.indicator] = obj

    def commit(self) -> None:
        self.committed = True

    def rollback(self) -> None:
        return None


def _make_incident_and_alert(*, src_ip: str | None, severity: str = "high") -> tuple[Incident, Alert]:
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    inc_id = uuid4()
    ev_id = uuid4()
    alert = Alert(
        id=uuid4(),
        dedup_key=f"rule_auth:TEST:{ev_id}",
        batch_id=uuid4(),
        event_id=ev_id,
        detector_type="rule_auth",
        detector_name="RULE_AUTH_BRUTE_FORCE",
        title="Test alert",
        description="Test alert",
        severity=severity,
        confidence=1.0,
        evidence={"event_ids": [str(ev_id)]},
        created_at=now,
    )
    inc = Incident(
        id=inc_id,
        dedup_key=f"inc:ip:{src_ip}:{alert.id}",
        entity_key=f"ip:{src_ip}" if src_ip else f"isolated:{alert.id}",
        title="Test incident",
        status="new",
        severity=severity,
        risk_score=50,
        risk_breakdown={"severity_points": 32, "volume_points": 3, "corroboration_points": 0, "confidence_points": 15, "ti_bonus_points": 0, "raw_total": 50, "clamped_score": 50},
        primary_src_ip=src_ip,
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
    return inc, alert


def test_global_public_ip_classification_ipv4_and_ipv6():
    # Non-global IPv4 blocked
    for ip in [
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.50",
        "127.0.0.1",
        "169.254.10.20",
        "100.64.0.1",
        "192.0.2.55",
        "198.51.100.77",
        "203.0.113.10",
        "224.0.0.1",
        "240.0.0.1",
        "0.0.0.0",
        "not-an-ip",
    ]:
        assert is_globally_routable_public_ip(ip) is False, f"Expected {ip} to be blocked"

    # Non-global IPv6 blocked
    for ip6 in [
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:192.168.1.1",
    ]:
        assert is_globally_routable_public_ip(ip6) is False, f"Expected {ip6} to be blocked"

    # Genuine public global IPs allowed
    assert is_globally_routable_public_ip("8.8.8.8") is True
    assert is_globally_routable_public_ip("1.1.1.1") is True
    assert is_globally_routable_public_ip("2606:4700:4700::1111") is True


def test_enrich_local_synthetic_malicious_and_idempotency(client):
    inc, alert = _make_incident_and_alert(src_ip="203.0.113.10", severity="critical")
    db = InMemoryEnrichDB(inc, [alert])
    app.dependency_overrides[get_db] = lambda: db

    r1 = client.post(f"/api/v1/incidents/{inc.id}/enrich")
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["reputation"] == "malicious"
    assert b1["is_synthetic_test"] is True
    assert b1["cache_hit"] is False
    assert b1["ti_bonus_points"] == 20
    # critical(40) + vol(3) + conf(15) + ti(20) = 78
    assert b1["risk_score"] == 78
    assert b1["risk_breakdown"]["ti_bonus_points"] == 20
    assert "RFC 5737 synthetic test indicator" in inc.threat_intel_summary["note"]

    # Second call hits cache and keeps risk_score identical (no double counting)
    r2 = client.post(f"/api/v1/incidents/{inc.id}/enrich")
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["cache_hit"] is True
    assert b2["risk_score"] == 78


def test_enrich_local_suspicious_and_private_unknown(client):
    inc_sus, alert_sus = _make_incident_and_alert(src_ip="198.51.100.77", severity="high")
    db_sus = InMemoryEnrichDB(inc_sus, [alert_sus])
    app.dependency_overrides[get_db] = lambda: db_sus

    r_sus = client.post(f"/api/v1/incidents/{inc_sus.id}/enrich")
    assert r_sus.status_code == 200
    assert r_sus.json()["reputation"] == "suspicious"
    assert r_sus.json()["ti_bonus_points"] == 10

    inc_priv, alert_priv = _make_incident_and_alert(src_ip="192.168.1.50", severity="medium")
    db_priv = InMemoryEnrichDB(inc_priv, [alert_priv])
    app.dependency_overrides[get_db] = lambda: db_priv

    r_priv = client.post(f"/api/v1/incidents/{inc_priv.id}/enrich")
    assert r_priv.status_code == 200
    assert r_priv.json()["reputation"] == "unknown"
    assert r_priv.json()["ti_bonus_points"] == 0
    assert r_priv.json()["is_synthetic_test"] is False


def test_cache_expiry_refreshes_indicator(client):
    inc, alert = _make_incident_and_alert(src_ip="203.0.113.10")
    db = InMemoryEnrichDB(inc, [alert])
    expired_time = datetime.now(timezone.utc) - timedelta(hours=1)
    db.cache["203.0.113.10"] = ThreatIntelCache(
        indicator="203.0.113.10",
        indicator_type="ip",
        reputation="unknown",
        confidence_score=0.0,
        source="stale_cache",
        is_synthetic_test=False,
        raw_response=None,
        fetched_at=expired_time - timedelta(hours=24),
        expires_at=expired_time,
    )
    app.dependency_overrides[get_db] = lambda: db

    resp = client.post(f"/api/v1/incidents/{inc.id}/enrich")
    assert resp.status_code == 200
    body = resp.json()
    assert body["cache_hit"] is False
    assert body["reputation"] == "malicious"
    assert body["source"] == "local_synthetic_feed"


def test_external_provider_disabled_by_default_and_non_global_blocked(client, monkeypatch):
    called = {"count": 0}

    def fake_query(*args, **kwargs):
        called["count"] += 1
        return None, "simulated timeout"

    monkeypatch.setattr(ti_service, "_query_abuseipdb", fake_query)

    # 1. Default TI_PROVIDER=local never calls external provider even for public IP
    inc_pub, alert_pub = _make_incident_and_alert(src_ip="8.8.8.8")
    db_pub = InMemoryEnrichDB(inc_pub, [alert_pub])
    app.dependency_overrides[get_db] = lambda: db_pub

    r_local = client.post(f"/api/v1/incidents/{inc_pub.id}/enrich")
    assert r_local.status_code == 200
    assert called["count"] == 0

    # 2. With TI_PROVIDER=abuseipdb, non-global IPv6 fd00::1 is blocked before external call
    monkeypatch.setattr(settings, "ti_provider", "abuseipdb")
    monkeypatch.setattr(settings, "abuseipdb_api_key", "dummy-secret-key")
    inc_v6, alert_v6 = _make_incident_and_alert(src_ip="fd00::1")
    db_v6 = InMemoryEnrichDB(inc_v6, [alert_v6])
    app.dependency_overrides[get_db] = lambda: db_v6

    r_v6 = client.post(f"/api/v1/incidents/{inc_v6.id}/enrich")
    assert r_v6.status_code == 200
    assert called["count"] == 0
    assert r_v6.json()["source"] == "blocked_non_global"

    # 3. With TI_PROVIDER=abuseipdb and public IP, failure falls back cleanly & does not cache
    db_pub.cache.clear()
    app.dependency_overrides[get_db] = lambda: db_pub
    r_fail = client.post(f"/api/v1/incidents/{inc_pub.id}/enrich")
    assert r_fail.status_code == 200
    assert called["count"] == 1
    fail_body = r_fail.json()
    assert fail_body["reputation"] == "unknown"
    assert fail_body["source"] == "fallback"
    assert fail_body["ti_bonus_points"] == 0
    assert "dummy-secret-key" not in str(fail_body)
    assert "8.8.8.8" not in db_pub.cache


def test_enrich_without_src_ip_rolls_back_on_db_error(client):
    from sqlalchemy.exc import OperationalError

    inc, alert = _make_incident_and_alert(src_ip="203.0.113.10")
    inc.primary_src_ip = None

    class FailingNoIpDB(InMemoryEnrichDB):
        def __init__(self) -> None:
            super().__init__(inc, [alert])
            self.rolled_back = False

        def commit(self) -> None:
            raise OperationalError("UPDATE", {}, Exception("db down"))

        def rollback(self) -> None:
            self.rolled_back = True

    db = FailingNoIpDB()
    app.dependency_overrides[get_db] = lambda: db
    resp = client.post(f"/api/v1/incidents/{inc.id}/enrich")
    assert resp.status_code == 500
    assert db.rolled_back is True
