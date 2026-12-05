from collections import defaultdict
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import Alert, Incident, IncidentAlert, NormalizedEvent
from app.schemas.incident import CorrelateResponse
from app.services.correlation.risk_scorer import compute_incident_risk

CORRELATION_WINDOW = timedelta(minutes=15)  # 900s fixed anchor window from first_seen
OPEN_INCIDENT_STATUSES = ("new", "investigating")


def _ensure_utc(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _derive_entity_key(
    alert: Alert, event: NormalizedEvent | None
) -> tuple[str, str | None, str | None]:
    src_ip = event.src_ip if event and event.src_ip else None
    username = event.username if event and event.username else None

    if src_ip:
        return f"ip:{src_ip}", src_ip, username
    if username:
        return f"user:{username.strip().lower()}", None, username
    return f"isolated:{alert.id}", None, None


def _build_incident_title(entity_key: str, primary_alert: Alert) -> str:
    if entity_key.startswith("ip:"):
        return f"Correlated activity from {entity_key[3:]}"
    if entity_key.startswith("user:"):
        return f"Correlated activity for user {entity_key[5:]}"
    return primary_alert.title


def correlate_alerts(
    db: Session,
    *,
    batch_id: UUID | None = None,
) -> CorrelateResponse:
    """Deterministically correlate uncorrelated alerts into incidents using a 15-min anchor window."""
    # Fetch all alerts (optionally scoped to batch_id) joined with their primary event
    stmt = (
        select(Alert, NormalizedEvent)
        .outerjoin(NormalizedEvent, Alert.event_id == NormalizedEvent.id)
    )
    if batch_id is not None:
        stmt = stmt.where(Alert.batch_id == batch_id)

    all_rows = list(db.execute(stmt).all())
    if not all_rows:
        return CorrelateResponse(
            batch_id=batch_id,
            alerts_evaluated=0,
            incidents_created=0,
            incidents_updated=0,
            alerts_linked=0,
            already_correlated_skipped=0,
        )

    all_alert_ids = [alert.id for alert, _ in all_rows]
    already_linked_ids = set(
        db.scalars(
            select(IncidentAlert.alert_id).where(IncidentAlert.alert_id.in_(all_alert_ids))
        ).all()
    )

    uncorrelated: list[tuple[Alert, NormalizedEvent | None, datetime]] = []
    skipped_already_correlated = 0
    for alert, event in all_rows:
        if alert.id in already_linked_ids:
            skipped_already_correlated += 1
            continue
        ts = _ensure_utc(event.timestamp if event and event.timestamp else alert.created_at)
        uncorrelated.append((alert, event, ts))

    if not uncorrelated:
        return CorrelateResponse(
            batch_id=batch_id,
            alerts_evaluated=len(all_rows),
            incidents_created=0,
            incidents_updated=0,
            alerts_linked=0,
            already_correlated_skipped=skipped_already_correlated,
        )

    # Sort deterministically by (event_timestamp, alert.id)
    uncorrelated.sort(key=lambda item: (item[2], str(item[0].id)))

    # Load existing OPEN incidents (resolved and false_positive are immutable)
    open_incidents = list(
        db.scalars(
            select(Incident)
            .where(Incident.status.in_(OPEN_INCIDENT_STATUSES))
            .order_by(Incident.first_seen.asc(), Incident.id.asc())
        ).all()
    )

    open_by_entity: dict[str, list[Incident]] = defaultdict(list)
    incident_alerts_map: dict[UUID, list[Alert]] = defaultdict(list)

    if open_incidents:
        open_ids = [inc.id for inc in open_incidents]
        existing_links = list(
            db.execute(
                select(IncidentAlert.incident_id, Alert)
                .join(Alert, IncidentAlert.alert_id == Alert.id)
                .where(IncidentAlert.incident_id.in_(open_ids))
            ).all()
        )
        for inc_id, linked_alert in existing_links:
            incident_alerts_map[inc_id].append(linked_alert)
        for inc in open_incidents:
            open_by_entity[inc.entity_key].append(inc)

    created_incidents: list[Incident] = []
    updated_incident_ids: set[UUID] = set()
    new_links: list[IncidentAlert] = []
    now_utc = datetime.now(timezone.utc)

    for alert, event, alert_ts in uncorrelated:
        entity_key, src_ip, username = _derive_entity_key(alert, event)

        # Find an open incident for this entity whose fixed 15-min anchor window includes alert_ts
        target_inc: Incident | None = None
        for candidate in open_by_entity.get(entity_key, []):
            anchor_ts = _ensure_utc(candidate.first_seen)
            delta = alert_ts - anchor_ts
            if timedelta(0) <= delta <= CORRELATION_WINDOW:
                target_inc = candidate
                break

        if target_inc is None:
            inc_id = uuid4()
            target_inc = Incident(
                id=inc_id,
                dedup_key=f"inc:{entity_key}:{alert.id}",
                entity_key=entity_key,
                title=_build_incident_title(entity_key, alert),
                status="new",
                severity=alert.severity,
                risk_score=0,
                risk_breakdown={},
                primary_src_ip=src_ip,
                primary_username=username,
                alert_count=0,
                first_seen=alert_ts,
                last_seen=alert_ts,
                mitre_tactics=[],
                mitre_techniques=[],
                threat_intel_summary=None,
                created_at=now_utc,
                updated_at=now_utc,
            )
            created_incidents.append(target_inc)
            open_by_entity[entity_key].append(target_inc)
        else:
            if target_inc not in created_incidents:
                updated_incident_ids.add(target_inc.id)
            if alert_ts > _ensure_utc(target_inc.last_seen):
                target_inc.last_seen = alert_ts
            if not target_inc.primary_username and username:
                target_inc.primary_username = username
            target_inc.updated_at = now_utc

        incident_alerts_map[target_inc.id].append(alert)
        target_inc.alert_count = len(incident_alerts_map[target_inc.id])
        score, highest_sev, breakdown = compute_incident_risk(incident_alerts_map[target_inc.id])
        target_inc.risk_score = score
        target_inc.severity = highest_sev
        target_inc.risk_breakdown = breakdown

        new_links.append(
            IncidentAlert(
                id=uuid4(),
                incident_id=target_inc.id,
                alert_id=alert.id,
                created_at=now_utc,
            )
        )

    try:
        if created_incidents:
            db.add_all(created_incidents)
            db.flush()
        if new_links:
            db.add_all(new_links)
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database error while persisting correlated incidents.",
        ) from exc

    return CorrelateResponse(
        batch_id=batch_id,
        alerts_evaluated=len(all_rows),
        incidents_created=len(created_incidents),
        incidents_updated=len(updated_incident_ids),
        alerts_linked=len(new_links),
        already_correlated_skipped=skipped_already_correlated,
    )
