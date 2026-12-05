from datetime import datetime, timezone
from uuid import uuid4

from app.db.models import Alert, Incident, IncidentAlert, IngestionBatch, NormalizedEvent, ThreatIntelCache
from app.db.session import get_db
from app.main import app


class InMemoryE2EDB:
    """Isolated in-memory database stub supporting the full M2->M6 pipeline without touching PostgreSQL."""

    def __init__(self) -> None:
        self.batches: list[IngestionBatch] = []
        self.events: list[NormalizedEvent] = []
        self.alerts: list[Alert] = []
        self.incidents: list[Incident] = []
        self.links: list[IncidentAlert] = []
        self.ti_cache: dict[str, ThreatIntelCache] = {}

    def add(self, obj) -> None:
        now = datetime.now(timezone.utc)
        if isinstance(obj, IngestionBatch):
            obj.created_at = obj.created_at or now
            self.batches.append(obj)
        elif isinstance(obj, NormalizedEvent):
            obj.id = obj.id or uuid4()
            obj.created_at = obj.created_at or now
            self.events.append(obj)
        elif isinstance(obj, ThreatIntelCache):
            self.ti_cache[obj.indicator] = obj

    def add_all(self, objs) -> None:
        for obj in objs:
            if isinstance(obj, Alert):
                obj.id = obj.id or uuid4()
                obj.created_at = obj.created_at or datetime.now(timezone.utc)
                self.alerts.append(obj)
            elif isinstance(obj, Incident):
                self.incidents.append(obj)
            elif isinstance(obj, IncidentAlert):
                self.links.append(obj)
            else:
                self.add(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        return None

    def refresh(self, obj) -> None:
        return None

    def rollback(self) -> None:
        return None

    def execute(self, stmt):
        text_sql = str(stmt)
        if "FROM alerts LEFT OUTER JOIN normalized_events" in text_sql:
            ev_by_id = {e.id: e for e in self.events}
            rows = [(a, ev_by_id.get(a.event_id)) for a in self.alerts]
        elif "FROM incident_alerts JOIN alerts" in text_sql:
            al_by_id = {a.id: a for a in self.alerts}
            rows = [(l.incident_id, al_by_id[l.alert_id]) for l in self.links if l.alert_id in al_by_id]
        elif "alerts.severity" in text_sql:
            c: dict[str, int] = {}
            for a in self.alerts:
                c[a.severity] = c.get(a.severity, 0) + 1
            rows = list(c.items())
        elif "alerts.detector_type" in text_sql:
            c = {}
            for a in self.alerts:
                c[a.detector_type] = c.get(a.detector_type, 0) + 1
            rows = list(c.items())
        elif "alerts.disposition" in text_sql:
            c = {}
            for a in self.alerts:
                disp = a.disposition or "needs_review"
                c[disp] = c.get(disp, 0) + 1
            rows = list(c.items())
        elif "incidents.status" in text_sql:
            c = {}
            for inc in self.incidents:
                c[inc.status] = c.get(inc.status, 0) + 1
            rows = list(c.items())
        elif "incidents.severity" in text_sql:
            c = {}
            for inc in self.incidents:
                c[inc.severity] = c.get(inc.severity, 0) + 1
            rows = list(c.items())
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
        if "count(*)" in text_sql.lower():
            if "ingestion_batches" in text_sql:
                return len(self.batches)
            if "normalized_events" in text_sql:
                return len(self.events)
            if "alerts" in text_sql:
                return len(self.alerts)
            if "incidents" in text_sql:
                return len(self.incidents)
        if "FROM incidents" in text_sql:
            return self.incidents[0] if self.incidents else None
        if "FROM threat_intel_cache" in text_sql:
            ind = self.incidents[0].primary_src_ip if self.incidents else None
            return self.ti_cache.get(ind) if ind else None
        return None

    def scalars(self, stmt):
        text_sql = str(stmt)
        if "SELECT alerts.dedup_key" in text_sql:
            rows = [a.dedup_key for a in self.alerts]
        elif "SELECT incident_alerts.alert_id" in text_sql:
            rows = [l.alert_id for l in self.links]
        elif "FROM alerts JOIN incident_alerts" in text_sql:
            al_by_id = {a.id: a for a in self.alerts}
            rows = [al_by_id[l.alert_id] for l in self.links if l.alert_id in al_by_id]
        elif "FROM alerts" in text_sql:
            rows = list(self.alerts)
        elif "FROM normalized_events" in text_sql:
            rows = list(self.events)
        elif "FROM incidents" in text_sql:
            rows = list(self.incidents)
        else:
            rows = []

        class _ScalarResult:
            def __init__(self, data):
                self._data = data

            def all(self):
                return self._data

        return _ScalarResult(rows)


def test_full_e2e_synthetic_soc_pipeline(client):
    db = InMemoryE2EDB()
    app.dependency_overrides[get_db] = lambda: db

    # Synthetic auth attack bundle from RFC 5737 malicious test IP 203.0.113.10:
    # 5 failed logins followed by 1 successful login for 'admin'
    jsonl_payload = "\n".join([
        '{"timestamp":"2026-12-04T10:00:00Z","src_ip":"203.0.113.10","dst_ip":"10.0.0.10","dst_port":22,"protocol":"SSH","username":"admin","event_action":"login_failed","outcome":"failure"}',
        '{"timestamp":"2026-12-04T10:00:10Z","src_ip":"203.0.113.10","dst_ip":"10.0.0.10","dst_port":22,"protocol":"SSH","username":"admin","event_action":"login_failed","outcome":"failure"}',
        '{"timestamp":"2026-12-04T10:00:20Z","src_ip":"203.0.113.10","dst_ip":"10.0.0.10","dst_port":22,"protocol":"SSH","username":"admin","event_action":"login_failed","outcome":"failure"}',
        '{"timestamp":"2026-12-04T10:00:30Z","src_ip":"203.0.113.10","dst_ip":"10.0.0.10","dst_port":22,"protocol":"SSH","username":"admin","event_action":"login_failed","outcome":"failure"}',
        '{"timestamp":"2026-12-04T10:00:40Z","src_ip":"203.0.113.10","dst_ip":"10.0.0.10","dst_port":22,"protocol":"SSH","username":"admin","event_action":"login_failed","outcome":"failure"}',
        '{"timestamp":"2026-12-04T10:01:00Z","src_ip":"203.0.113.10","dst_ip":"10.0.0.10","dst_port":22,"protocol":"SSH","username":"admin","event_action":"login_success","outcome":"success"}',
    ]).encode("utf-8")

    # 1. Ingest
    up = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("e2e_auth.jsonl", jsonl_payload, "application/x-ndjson")},
        data={"source_type": "auth"},
    )
    assert up.status_code == 201
    batch_id = up.json()["batch_id"]
    assert up.json()["parsed_records"] == 6

    # 2. Detect
    det = client.post("/api/v1/detect/run", json={"batch_id": batch_id})
    assert det.status_code == 200
    assert det.json()["rule_alerts_created"] >= 2

    # 3. Correlate
    cor = client.post("/api/v1/incidents/correlate", json={"batch_id": batch_id})
    assert cor.status_code == 200
    assert cor.json()["incidents_created"] == 1
    inc_id = db.incidents[0].id

    # 4. Enrich (RFC 5737 synthetic malicious IP -> +20 TI bonus)
    enr = client.post(f"/api/v1/incidents/{inc_id}/enrich")
    assert enr.status_code == 200
    assert enr.json()["reputation"] == "malicious"
    assert enr.json()["is_synthetic_test"] is True
    assert enr.json()["ti_bonus_points"] == 20

    # 5. Map MITRE (T1078 + T1110)
    mit = client.post(f"/api/v1/incidents/{inc_id}/mitre")
    assert mit.status_code == 200
    mapped_ids = [t["technique_id"] for t in mit.json()["mitre_techniques"]]
    assert "T1078" in mapped_ids
    assert "T1110" in mapped_ids

    # 6. Ask Copilot
    cop = client.post(
        f"/api/v1/incidents/{inc_id}/copilot",
        json={"question": "Why does this incident have this risk score?"},
    )
    assert cop.status_code == 200
    assert cop.json()["provider_used"] == "local_grounded"
    assert len(cop.json()["citations"]) >= 4

    # 7. Dashboard Summary & Report Export
    summ = client.get("/api/v1/dashboard/summary")
    assert summ.status_code == 200
    assert summ.json()["total_incidents"] == 1
    assert summ.json()["total_events"] == 6

    rep_md = client.get(f"/api/v1/incidents/{inc_id}/report?format=markdown")
    assert rep_md.status_code == 200
    assert "T1078" in rep_md.text
    assert "203.0.113.10" in rep_md.text
