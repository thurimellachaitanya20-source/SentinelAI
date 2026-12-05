import json
import re
from pathlib import Path
from uuid import uuid4

from fastapi import HTTPException, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import IngestionBatch, NormalizedEvent
from app.schemas.event import SourceType
from app.schemas.ingest import IngestUploadResponse
from app.services.ingestion.parsers import ParseResult, parse_csv, parse_jsonl

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
ALLOWED_EXTENSIONS = {".csv", ".jsonl", ".ndjson"}
CHUNK_SIZE = 500


def sanitize_filename(filename: str | None) -> str:
    """Return a safe display-only filename without directory traversal components."""
    base = Path(filename or "upload.log").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    return cleaned[:255] or "upload.log"


def ingest_log_file(
    db: Session,
    *,
    filename: str | None,
    content: bytes,
    source_type: SourceType,
    source_name: str | None = None,
) -> IngestUploadResponse:
    """Validate, parse, and transactionally persist an uploaded CSV or JSONL log file."""
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext or 'none'}'. Allowed: .csv, .jsonl, .ndjson",
        )

    if len(content) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Uploaded file exceeds maximum allowed size of {MAX_UPLOAD_BYTES} bytes (10 MB).",
        )

    raw_source_name = (source_name or "").strip()
    if "\x00" in raw_source_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="source_name must not contain NUL (0x00) bytes.",
        )
    if len(raw_source_name) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="source_name must be 128 characters or fewer.",
        )
    effective_source_name = raw_source_name or safe_name[:128]

    try:
        if ext == ".csv":
            parsed: ParseResult = parse_csv(
                content, source_type=source_type, source_name=effective_source_name
            )
        else:
            parsed = parse_jsonl(
                content, source_type=source_type, source_name=effective_source_name
            )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    if parsed.total_records == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file contains no log records.",
        )

    batch_id = uuid4()
    batch = IngestionBatch(
        id=batch_id,
        filename=safe_name,
        source_type=source_type.value,
        total_records=parsed.total_records,
        parsed_records=parsed.parsed_records,
        failed_records=parsed.failed_records,
    )

    try:
        db.add(batch)
        db.flush()

        for idx in range(0, len(parsed.events), CHUNK_SIZE):
            chunk = parsed.events[idx : idx + CHUNK_SIZE]
            orm_events = [
                NormalizedEvent(
                    batch_id=batch_id,
                    timestamp=ev.timestamp,
                    source_type=ev.source_type.value,
                    source_name=ev.source_name,
                    src_ip=str(ev.src_ip) if ev.src_ip is not None else None,
                    src_port=ev.src_port,
                    dst_ip=str(ev.dst_ip) if ev.dst_ip is not None else None,
                    dst_port=ev.dst_port,
                    protocol=ev.protocol,
                    username=ev.username,
                    hostname=ev.hostname,
                    event_action=ev.event_action,
                    outcome=ev.outcome.value,
                    ml_features=ev.ml_features,
                    raw_log=(
                        json.dumps(ev.raw_log, default=str)
                        if isinstance(ev.raw_log, dict)
                        else str(ev.raw_log)
                    ),
                )
                for ev in chunk
            ]
            db.add_all(orm_events)

        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database error while persisting ingestion batch.",
        ) from exc

    return IngestUploadResponse(
        batch_id=batch_id,
        filename=safe_name,
        source_type=source_type,
        total_records=parsed.total_records,
        parsed_records=parsed.parsed_records,
        failed_records=parsed.failed_records,
        errors=parsed.errors,
    )
