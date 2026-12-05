from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import Alert, Incident, IncidentAlert
from app.db.session import get_db
from app.schemas.detection import AlertRead, AlertSeverity
from app.schemas.enrichment import IncidentEnrichResponse, IncidentMitreResponse
from app.schemas.incident import (
    CorrelateRequest,
    CorrelateResponse,
    IncidentDetailRead,
    IncidentRead,
    IncidentStatus,
    IncidentUpdateRequest,
    PaginatedIncidentsResponse,
)
from app.schemas.reporting import IncidentReportJson
from app.services.correlation.correlator import correlate_alerts
from app.services.enrichment.mitre_mapper import map_incident_mitre
from app.services.enrichment.threat_intel import enrich_incident
from app.services.reporting.service import (
    build_incident_report_data,
    render_incident_report_markdown,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.post("/correlate", response_model=CorrelateResponse)
def run_correlation(
    payload: CorrelateRequest | None = None,
    db: Session = Depends(get_db),
) -> CorrelateResponse:
    """Deterministically correlate uncorrelated alerts into incidents."""
    batch_id = payload.batch_id if payload is not None else None
    return correlate_alerts(db, batch_id=batch_id)


@router.get("", response_model=PaginatedIncidentsResponse)
def list_incidents(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    status_filter: IncidentStatus | None = Query(default=None, alias="status"),
    severity: AlertSeverity | None = Query(default=None),
    db: Session = Depends(get_db),
) -> PaginatedIncidentsResponse:
    """List correlated incidents ordered by risk_score descending."""
    base_stmt = select(Incident)
    count_stmt = select(func.count()).select_from(Incident)

    if status_filter is not None:
        base_stmt = base_stmt.where(Incident.status == status_filter.value)
        count_stmt = count_stmt.where(Incident.status == status_filter.value)

    if severity is not None:
        base_stmt = base_stmt.where(Incident.severity == severity.value)
        count_stmt = count_stmt.where(Incident.severity == severity.value)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        base_stmt.order_by(Incident.risk_score.desc(), Incident.last_seen.desc())
        .offset(offset)
        .limit(limit)
    ).all()

    return PaginatedIncidentsResponse(
        items=[IncidentRead.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{incident_id}", response_model=IncidentDetailRead)
def get_incident_detail(
    incident_id: UUID,
    db: Session = Depends(get_db),
) -> IncidentDetailRead:
    """Return a single incident with its risk breakdown and linked alerts."""
    incident = db.scalar(select(Incident).where(Incident.id == incident_id))
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    linked_alerts = db.scalars(
        select(Alert)
        .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
        .where(IncidentAlert.incident_id == incident_id)
        .order_by(Alert.created_at.asc())
    ).all()

    base = IncidentRead.model_validate(incident).model_dump()
    base["alerts"] = [AlertRead.model_validate(a) for a in linked_alerts]
    return IncidentDetailRead(**base)


@router.patch("/{incident_id}", response_model=IncidentRead)
def update_incident(
    incident_id: UUID,
    payload: IncidentUpdateRequest,
    db: Session = Depends(get_db),
) -> IncidentRead:
    """Update incident triage status and/or analyst notes."""
    incident = db.scalar(select(Incident).where(Incident.id == incident_id))
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    if payload.status is not None:
        incident.status = payload.status.value
    if payload.analyst_notes is not None:
        incident.analyst_notes = payload.analyst_notes
    incident.updated_at = datetime.now(timezone.utc)

    try:
        db.commit()
        db.refresh(incident)
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database error while updating incident.",
        ) from exc
    return IncidentRead.model_validate(incident)


@router.post("/{incident_id}/enrich", response_model=IncidentEnrichResponse)
def enrich_incident_endpoint(
    incident_id: UUID,
    db: Session = Depends(get_db),
) -> IncidentEnrichResponse:
    """Enrich an incident's primary IP indicator using Threat Intelligence and update risk score."""
    return enrich_incident(db, incident_id=incident_id)


@router.post("/{incident_id}/mitre", response_model=IncidentMitreResponse)
def map_incident_mitre_endpoint(
    incident_id: UUID,
    db: Session = Depends(get_db),
) -> IncidentMitreResponse:
    """Deterministically map an incident to MITRE ATT&CK techniques based on verified evidence."""
    return map_incident_mitre(db, incident_id=incident_id)


@router.get(
    "/{incident_id}/report",
    response_model=IncidentReportJson,
)
def export_incident_report(
    incident_id: UUID,
    format: Literal["markdown", "json"] = Query(default="json"),
    db: Session = Depends(get_db),
):
    """Export an evidence-grounded incident investigation report in JSON or Markdown."""
    report = build_incident_report_data(db, incident_id=incident_id)
    if format == "markdown":
        md_text = render_incident_report_markdown(report)
        return PlainTextResponse(
            content=md_text,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="incident-{incident_id}.md"'},
        )
    return JSONResponse(
        content=report.model_dump(mode="json"),
        headers={"Content-Disposition": f'attachment; filename="incident-{incident_id}.json"'},
    )
