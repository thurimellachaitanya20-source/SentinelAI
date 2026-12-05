from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import Alert, AlertReviewHistory
from app.db.session import get_db
from app.schemas.detection import (
    AlertDetailRead,
    AlertDisposition,
    AlertRead,
    AlertReviewHistoryRead,
    AlertReviewRequest,
    AlertSeverity,
    DetectorType,
    DetectRunRequest,
    DetectRunResponse,
    ModelMetadataResponse,
    PaginatedAlertsResponse,
)
from app.services.detection.ml_detector import NidsMLDetector
from app.services.detection.service import run_detection

router = APIRouter(tags=["detection"])


@router.get("/detect/model", response_model=ModelMetadataResponse)
def get_detection_model_metadata() -> ModelMetadataResponse:
    """Return explicit feature schema, status, and isolation metadata for the active ML detector."""
    return ModelMetadataResponse(**NidsMLDetector().get_model_metadata())


@router.post("/detect/run", response_model=DetectRunResponse)
def trigger_detection(
    payload: DetectRunRequest,
    db: Session = Depends(get_db),
) -> DetectRunResponse:
    """Run separated ML (nids_flow) and rule-based (auth) detection on normalized events."""
    return run_detection(
        db,
        batch_id=payload.batch_id,
        run_ml=payload.run_ml,
        run_rules=payload.run_rules,
    )


@router.get("/alerts", response_model=PaginatedAlertsResponse)
def list_alerts(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    detector_type: DetectorType | None = Query(default=None),
    severity: AlertSeverity | None = Query(default=None),
    disposition: AlertDisposition | None = Query(default=None),
    batch_id: UUID | None = Query(default=None),
    db: Session = Depends(get_db),
) -> PaginatedAlertsResponse:
    """List persisted detection alerts with pagination, filters, and full-set disposition counts."""
    base_stmt = select(Alert)
    count_stmt = select(func.count()).select_from(Alert)
    disp_stmt = select(Alert.disposition, func.count()).group_by(Alert.disposition)

    if detector_type is not None:
        base_stmt = base_stmt.where(Alert.detector_type == detector_type.value)
        count_stmt = count_stmt.where(Alert.detector_type == detector_type.value)
        disp_stmt = disp_stmt.where(Alert.detector_type == detector_type.value)

    if severity is not None:
        base_stmt = base_stmt.where(Alert.severity == severity.value)
        count_stmt = count_stmt.where(Alert.severity == severity.value)
        disp_stmt = disp_stmt.where(Alert.severity == severity.value)

    if batch_id is not None:
        base_stmt = base_stmt.where(Alert.batch_id == batch_id)
        count_stmt = count_stmt.where(Alert.batch_id == batch_id)
        disp_stmt = disp_stmt.where(Alert.batch_id == batch_id)

    disposition_counts = {
        AlertDisposition.TRUE_POSITIVE.value: 0,
        AlertDisposition.FALSE_POSITIVE.value: 0,
        AlertDisposition.NEEDS_REVIEW.value: 0,
    }
    for disp_key, cnt in db.execute(disp_stmt).all():
        if disp_key is not None:
            disposition_counts[str(disp_key)] = int(cnt)

    if disposition is not None:
        base_stmt = base_stmt.where(Alert.disposition == disposition.value)
        count_stmt = count_stmt.where(Alert.disposition == disposition.value)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        base_stmt.order_by(Alert.created_at.desc()).offset(offset).limit(limit)
    ).all()

    return PaginatedAlertsResponse(
        items=[AlertRead.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
        disposition_counts=disposition_counts,
    )


def _get_alert_detail_response(db: Session, alert: Alert) -> AlertDetailRead:
    history_rows = db.scalars(
        select(AlertReviewHistory)
        .where(AlertReviewHistory.alert_id == alert.id)
        .order_by(AlertReviewHistory.changed_at.asc(), AlertReviewHistory.id.asc())
    ).all()
    base = AlertRead.model_validate(alert).model_dump()
    base["review_history"] = [AlertReviewHistoryRead.model_validate(h) for h in history_rows]
    return AlertDetailRead(**base)


@router.get("/alerts/{alert_id}", response_model=AlertDetailRead)
def get_alert_detail(
    alert_id: UUID,
    db: Session = Depends(get_db),
) -> AlertDetailRead:
    """Return a single alert with its disposition fields and chronological review audit history."""
    alert = db.scalar(select(Alert).where(Alert.id == alert_id))
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )
    return _get_alert_detail_response(db, alert)


@router.patch("/alerts/{alert_id}/review", response_model=AlertDetailRead)
def review_alert(
    alert_id: UUID,
    payload: AlertReviewRequest,
    db: Session = Depends(get_db),
) -> AlertDetailRead:
    """Persist an analyst alert disposition and rationale change atomically with an audit entry."""
    alert = db.scalar(select(Alert).where(Alert.id == alert_id))
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found.",
        )

    prev_disp = alert.disposition or AlertDisposition.NEEDS_REVIEW.value
    prev_rat = alert.analyst_rationale
    new_disp = payload.disposition.value
    new_rat = payload.analyst_rationale

    # Skip write and audit creation on no-op submission
    if new_disp == prev_disp and new_rat == prev_rat:
        return _get_alert_detail_response(db, alert)

    now_utc = datetime.now(timezone.utc)
    alert.disposition = new_disp
    alert.analyst_rationale = new_rat
    alert.reviewed_at = (
        None if payload.disposition == AlertDisposition.NEEDS_REVIEW else now_utc
    )

    history_entry = AlertReviewHistory(
        id=uuid4(),
        alert_id=alert.id,
        previous_disposition=prev_disp,
        new_disposition=new_disp,
        previous_rationale=prev_rat,
        new_rationale=new_rat,
        changed_at=now_utc,
    )
    db.add(history_entry)

    try:
        db.commit()
        db.refresh(alert)
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database error while saving alert review.",
        ) from exc

    return _get_alert_detail_response(db, alert)
