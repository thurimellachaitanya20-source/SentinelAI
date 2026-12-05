from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import NormalizedEvent
from app.db.session import get_db
from app.schemas.event import NormalizedEventRead, SourceType
from app.schemas.ingest import PaginatedEventsResponse

router = APIRouter(prefix="/events", tags=["events"])


@router.get("", response_model=PaginatedEventsResponse)
def list_normalized_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    source_type: SourceType | None = Query(default=None),
    batch_id: UUID | None = Query(default=None),
    db: Session = Depends(get_db),
) -> PaginatedEventsResponse:
    """List normalized security events with pagination and optional filters."""
    base_stmt = select(NormalizedEvent)
    count_stmt = select(func.count()).select_from(NormalizedEvent)

    if source_type is not None:
        base_stmt = base_stmt.where(NormalizedEvent.source_type == source_type.value)
        count_stmt = count_stmt.where(NormalizedEvent.source_type == source_type.value)

    if batch_id is not None:
        base_stmt = base_stmt.where(NormalizedEvent.batch_id == batch_id)
        count_stmt = count_stmt.where(NormalizedEvent.batch_id == batch_id)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        base_stmt.order_by(NormalizedEvent.timestamp.desc()).offset(offset).limit(limit)
    ).all()

    return PaginatedEventsResponse(
        items=[NormalizedEventRead.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )
