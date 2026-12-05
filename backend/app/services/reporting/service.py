from datetime import datetime, timezone
import re
from typing import Any
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import Alert, Incident, IncidentAlert, IngestionBatch, NormalizedEvent
from app.schemas.reporting import DashboardSummaryResponse, IncidentReportJson


def _group_counts(rows: list[tuple[str | None, int]]) -> dict[str, int]:
    return {str(key): int(count) for key, count in rows if key is not None}


def get_dashboard_summary(db: Session) -> DashboardSummaryResponse:
    """Compute exact aggregate counts directly from PostgreSQL tables."""
    total_batches = int(db.scalar(select(func.count()).select_from(IngestionBatch)) or 0)
    total_events = int(db.scalar(select(func.count()).select_from(NormalizedEvent)) or 0)
    total_alerts = int(db.scalar(select(func.count()).select_from(Alert)) or 0)
    total_incidents = int(db.scalar(select(func.count()).select_from(Incident)) or 0)

    alerts_by_severity = _group_counts(
        list(db.execute(select(Alert.severity, func.count()).group_by(Alert.severity)).all())
    )
    alerts_by_detector = _group_counts(
        list(
            db.execute(
                select(Alert.detector_type, func.count()).group_by(Alert.detector_type)
            ).all()
        )
    )
    alerts_by_disposition = {
        "needs_review": 0,
        "true_positive": 0,
        "false_positive": 0,
    }
    alerts_by_disposition.update(
        _group_counts(
            list(
                db.execute(
                    select(Alert.disposition, func.count()).group_by(Alert.disposition)
                ).all()
            )
        )
    )
    incidents_by_status = _group_counts(
        list(db.execute(select(Incident.status, func.count()).group_by(Incident.status)).all())
    )
    incidents_by_severity = _group_counts(
        list(
            db.execute(select(Incident.severity, func.count()).group_by(Incident.severity)).all()
        )
    )

    return DashboardSummaryResponse(
        total_batches=total_batches,
        total_events=total_events,
        total_alerts=total_alerts,
        total_incidents=total_incidents,
        alerts_by_severity=alerts_by_severity,
        alerts_by_detector_type=alerts_by_detector,
        alerts_by_disposition=alerts_by_disposition,
        incidents_by_status=incidents_by_status,
        incidents_by_severity=incidents_by_severity,
    )


def _collect_event_ids(alerts: list[Alert]) -> list[UUID]:
    ids: set[UUID] = set()
    for alert in alerts:
        if alert.event_id is not None:
            ids.add(alert.event_id)
        if isinstance(alert.evidence, dict):
            raw_ids = alert.evidence.get("event_ids")
            if isinstance(raw_ids, list):
                for raw_id in raw_ids:
                    try:
                        ids.add(UUID(str(raw_id)))
                    except (TypeError, ValueError):
                        continue
    return list(ids)


def build_incident_report_data(db: Session, *, incident_id: UUID) -> IncidentReportJson:
    """Build a deterministic, evidence-grounded report for one incident."""
    incident = db.scalar(select(Incident).where(Incident.id == incident_id))
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    alerts = list(
        db.scalars(
            select(Alert)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
            .order_by(Alert.created_at.asc(), Alert.id.asc())
        ).all()
    )

    event_ids = _collect_event_ids(alerts)
    events: list[NormalizedEvent] = []
    if event_ids:
        events = list(
            db.scalars(
                select(NormalizedEvent)
                .where(NormalizedEvent.id.in_(event_ids))
                .order_by(NormalizedEvent.timestamp.asc(), NormalizedEvent.id.asc())
            ).all()
        )

    observed_alerts = [
        {
            "alert_id": str(a.id),
            "detector_type": a.detector_type,
            "detector_name": a.detector_name,
            "severity": a.severity,
            "confidence": a.confidence,
            "title": a.title,
            "created_at": a.created_at.isoformat(),
        }
        for a in alerts
    ]
    observed_events = [
        {
            "event_id": str(e.id),
            "timestamp": e.timestamp.isoformat(),
            "source_type": e.source_type,
            "src_ip": e.src_ip,
            "dst_ip": e.dst_ip,
            "dst_port": e.dst_port,
            "username": e.username,
            "event_action": e.event_action,
            "outcome": e.outcome,
        }
        for e in events
    ]

    if isinstance(incident.threat_intel_summary, dict):
        ti_section: dict[str, Any] = {
            "enriched": True,
            **incident.threat_intel_summary,
        }
    else:
        ti_section = {
            "enriched": False,
            "status": "Not yet enriched",
        }

    if incident.mitre_techniques:
        mitre_section: dict[str, Any] = {
            "mapped": True,
            "tactics": incident.mitre_tactics,
            "techniques": incident.mitre_techniques,
        }
    else:
        mitre_section = {
            "mapped": False,
            "tactics": [],
            "techniques": [],
            "status": "No MITRE ATT&CK techniques mapped (insufficient or unconfirmed evidence).",
        }

    disclaimers = [
        "Risk score (0-100) is a heuristic triage priority score, not a calibrated probability.",
        "MITRE ATT&CK mappings represent analyst context only and do not confirm an attack occurred.",
    ]
    if ti_section.get("is_synthetic_test"):
        disclaimers.append(
            "Threat-intelligence indicator is an RFC 5737 synthetic test indicator, not real reputation intelligence."
        )

    return IncidentReportJson(
        report_generated_at=datetime.now(timezone.utc),
        incident_id=incident.id,
        title=incident.title,
        status=incident.status,
        severity=incident.severity,
        entity_key=incident.entity_key,
        primary_src_ip=incident.primary_src_ip,
        primary_username=incident.primary_username,
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        observed_facts={
            "alert_count": incident.alert_count,
            "alerts": observed_alerts,
            "linked_event_count": len(observed_events),
            "events": observed_events,
        },
        derived_risk={
            "risk_score": incident.risk_score,
            "risk_breakdown": incident.risk_breakdown,
        },
        threat_intelligence=ti_section,
        mitre_context=mitre_section,
        analyst_triage={
            "status": incident.status,
            "analyst_notes": incident.analyst_notes or "None recorded.",
        },
        limitations_and_disclaimers=disclaimers,
    )


def _sanitize_md_inline(value: Any, *, default: str = "N/A") -> str:
    """Flatten untrusted values for safe single-line Markdown rendering."""
    if value is None:
        return default
    cleaned = re.sub(r"[\x00-\x1f\x7f<>`]", " ", str(value))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned or default


def render_incident_report_markdown(report: IncidentReportJson) -> str:
    """Render an IncidentReportJson into a clean, deterministic Markdown report."""
    lines = [
        "# SentinelAI Incident Investigation Report",
        "",
        f"- **Incident ID:** `{report.incident_id}`",
        f"- **Title:** {_sanitize_md_inline(report.title)}",
        f"- **Status:** `{report.status}` | **Severity:** `{report.severity}`",
        f"- **Entity Key:** `{_sanitize_md_inline(report.entity_key)}`",
        f"- **Primary Source IP:** `{_sanitize_md_inline(report.primary_src_ip)}` | **Primary Username:** `{_sanitize_md_inline(report.primary_username)}`",
        f"- **Time Window:** `{report.first_seen.isoformat()}` to `{report.last_seen.isoformat()}`",
        f"- **Generated At:** `{report.report_generated_at.isoformat()}`",
        "",
        "## 1. Derived Heuristic Risk Score",
        f"- **Score:** `{report.derived_risk['risk_score']}/100` *(heuristic triage priority score, not a calibrated probability)*",
        f"- **Breakdown:** `{report.derived_risk['risk_breakdown']}`",
        "",
        "## 2. Observed Facts (Alerts & Events)",
        f"- **Linked Alerts:** {report.observed_facts['alert_count']}",
    ]

    for a in report.observed_facts["alerts"]:
        lines.append(
            f"  - Alert `{a['alert_id']}`: `{_sanitize_md_inline(a['detector_type'])}` / `{_sanitize_md_inline(a['detector_name'])}` "
            f"(severity=`{a['severity']}`, confidence=`{a['confidence']}`)"
        )

    lines.append(f"- **Linked Normalized Events:** {report.observed_facts['linked_event_count']}")
    for e in report.observed_facts["events"]:
        lines.append(
            f"  - Event `{e['event_id']}` (`{e['timestamp']}`): `{_sanitize_md_inline(e['source_type'])}` "
            f"`{_sanitize_md_inline(e['event_action'])}` (`{_sanitize_md_inline(e['outcome'])}`) "
            f"src=`{_sanitize_md_inline(e['src_ip'], default='None')}` user=`{_sanitize_md_inline(e['username'], default='None')}`"
        )

    lines.extend(["", "## 3. Threat-Intelligence Enrichment"])
    if report.threat_intelligence.get("enriched"):
        lines.append(
            f"- **Indicator:** `{_sanitize_md_inline(report.threat_intelligence.get('indicator'))}` | "
            f"**Reputation:** `{_sanitize_md_inline(report.threat_intelligence.get('reputation'))}` | "
            f"**Source:** `{_sanitize_md_inline(report.threat_intelligence.get('source'))}`"
        )
    else:
        lines.append(f"- {_sanitize_md_inline(report.threat_intelligence.get('status', 'Not yet enriched'))}")

    lines.extend(["", "## 4. MITRE ATT&CK Analyst Context"])
    if report.mitre_context.get("mapped"):
        for t in report.mitre_context["techniques"]:
            lines.append(
                f"- **{_sanitize_md_inline(t.get('technique_id'))} — {_sanitize_md_inline(t.get('name'))}** "
                f"({_sanitize_md_inline(t.get('tactic'))}): {_sanitize_md_inline(t.get('rationale'))}"
            )
    else:
        lines.append(f"- {_sanitize_md_inline(report.mitre_context.get('status'))}")

    lines.extend(
        [
            "",
            "## 5. Analyst Triage",
            f"- **Status:** `{report.analyst_triage['status']}`",
            f"- **Notes:** {_sanitize_md_inline(report.analyst_triage['analyst_notes'], default='None recorded.')}",
            "",
            "## 6. Limitations & Disclaimers",
        ]
    )
    for d in report.limitations_and_disclaimers:
        lines.append(f"- {d}")

    return "\n".join(lines) + "\n"
