from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import Alert, NormalizedEvent
from app.schemas.detection import DetectRunResponse
from app.schemas.event import SourceType
from app.services.detection.auth_rules import AlertCandidate, evaluate_auth_rules
from app.services.detection.ml_detector import NidsMLDetector


def run_detection(
    db: Session,
    *,
    batch_id: UUID | None = None,
    run_ml: bool = True,
    run_rules: bool = True,
    ml_detector: NidsMLDetector | None = None,
) -> DetectRunResponse:
    """Run separated ML (nids_flow) and rule-based (auth) detection with idempotent persistence."""
    stmt = select(NormalizedEvent).order_by(NormalizedEvent.timestamp.asc(), NormalizedEvent.id.asc())
    if batch_id is not None:
        stmt = stmt.where(NormalizedEvent.batch_id == batch_id)

    events = list(db.scalars(stmt).all())
    nids_events = [e for e in events if e.source_type == SourceType.NIDS_FLOW.value]
    auth_events = [e for e in events if e.source_type == SourceType.AUTH.value]

    candidates: list[AlertCandidate] = []
    skipped_events = 0
    warnings: list[str] = []
    ml_status = "disabled"

    if run_ml:
        detector = ml_detector or NidsMLDetector()
        ml_result = detector.evaluate(nids_events)
        candidates.extend(ml_result.alerts)
        skipped_events += ml_result.skipped_events
        ml_status = ml_result.ml_status
        warnings.extend(ml_result.warnings)

    if run_rules:
        rule_result = evaluate_auth_rules(auth_events)
        candidates.extend(rule_result.alerts)
        skipped_events += rule_result.skipped_events

    if not candidates:
        return DetectRunResponse(
            batch_id=batch_id,
            events_evaluated=len(events),
            ml_alerts_created=0,
            rule_alerts_created=0,
            duplicates_skipped=0,
            skipped_events=skipped_events,
            ml_status=ml_status,  # type: ignore[arg-type]
            warnings=warnings,
        )

    # Deduplicate against existing persisted alerts and within the candidate list
    candidate_keys = [c.dedup_key for c in candidates]
    existing_keys = set(
        db.scalars(select(Alert.dedup_key).where(Alert.dedup_key.in_(candidate_keys))).all()
    )

    new_alerts: list[Alert] = []
    seen_keys = set(existing_keys)
    duplicates_skipped = 0
    ml_created = 0
    rule_created = 0

    for c in candidates:
        if c.dedup_key in seen_keys:
            duplicates_skipped += 1
            continue
        seen_keys.add(c.dedup_key)
        new_alerts.append(
            Alert(
                dedup_key=c.dedup_key,
                batch_id=c.batch_id,
                event_id=c.event_id,
                detector_type=c.detector_type.value,
                detector_name=c.detector_name,
                title=c.title,
                description=c.description,
                severity=c.severity.value,
                confidence=c.confidence,
                evidence=c.evidence,
                disposition="needs_review",
            )
        )
        if c.detector_type.value == "ml_nids":
            ml_created += 1
        else:
            rule_created += 1

    if new_alerts:
        try:
            db.add_all(new_alerts)
            db.commit()
        except SQLAlchemyError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Database error while persisting detection alerts.",
            ) from exc

    return DetectRunResponse(
        batch_id=batch_id,
        events_evaluated=len(events),
        ml_alerts_created=ml_created,
        rule_alerts_created=rule_created,
        duplicates_skipped=duplicates_skipped,
        skipped_events=skipped_events,
        ml_status=ml_status,  # type: ignore[arg-type]
        warnings=warnings,
    )
