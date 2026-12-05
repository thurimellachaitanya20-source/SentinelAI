from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.schemas.event import NormalizedEventRead, SourceType


class IngestErrorItem(BaseModel):
    """Bounded per-record error detail returned when a log line fails parsing."""

    line_number: int
    error: str
    raw_preview: str


class IngestUploadResponse(BaseModel):
    """Response returned after processing an uploaded log file."""

    batch_id: UUID
    filename: str
    source_type: SourceType
    total_records: int
    parsed_records: int
    failed_records: int
    errors: list[IngestErrorItem]


class IngestionBatchRead(BaseModel):
    """Read schema for persisted ingestion batches."""

    id: UUID
    filename: str
    source_type: SourceType
    total_records: int
    parsed_records: int
    failed_records: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PaginatedBatchesResponse(BaseModel):
    """Paginated list of ingestion batches."""

    items: list[IngestionBatchRead]
    total: int
    limit: int
    offset: int


class PaginatedEventsResponse(BaseModel):
    """Paginated list of normalized security events."""

    items: list[NormalizedEventRead]
    total: int
    limit: int
    offset: int
