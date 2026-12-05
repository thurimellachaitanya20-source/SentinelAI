from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import IngestionBatch
from app.db.session import get_db
from app.schemas.event import SourceType
from app.schemas.ingest import IngestionBatchRead, IngestUploadResponse, PaginatedBatchesResponse
from app.services.ingestion.service import MAX_UPLOAD_BYTES, ingest_log_file

router = APIRouter(prefix="/ingest", tags=["ingestion"])


@router.post(
    "/upload",
    response_model=IngestUploadResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_log_file(
    file: UploadFile = File(...),
    source_type: SourceType = Form(...),
    source_name: str | None = Form(default=None),
    db: Session = Depends(get_db),
) -> IngestUploadResponse:
    """Upload a synthetic CSV or JSONL log file, normalize valid events, and persist them."""
    # Read at most MAX_UPLOAD_BYTES + 1 bytes to enforce the 10 MB limit safely.
    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Uploaded file exceeds maximum allowed size of {MAX_UPLOAD_BYTES} bytes (10 MB).",
        )
    return ingest_log_file(
        db,
        filename=file.filename,
        content=content,
        source_type=source_type,
        source_name=source_name,
    )


@router.get("/batches", response_model=PaginatedBatchesResponse)
def list_ingestion_batches(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    source_type: SourceType | None = Query(default=None),
    db: Session = Depends(get_db),
) -> PaginatedBatchesResponse:
    """List persisted ingestion batches with pagination."""
    base_stmt = select(IngestionBatch)
    count_stmt = select(func.count()).select_from(IngestionBatch)

    if source_type is not None:
        base_stmt = base_stmt.where(IngestionBatch.source_type == source_type.value)
        count_stmt = count_stmt.where(IngestionBatch.source_type == source_type.value)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        base_stmt.order_by(IngestionBatch.created_at.desc()).offset(offset).limit(limit)
    ).all()

    return PaginatedBatchesResponse(
        items=[IngestionBatchRead.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )
