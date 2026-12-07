import io
import json
import re
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

from fastapi import HTTPException, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import IngestionBatch, NormalizedEvent
from app.schemas.event import SourceType
from app.schemas.ingest import IngestUploadResponse
from app.services.ingestion.parsers import (
    BoundedBinaryReader,
    MAX_RECORD_CHARS,
    MAX_RECORDS_PER_BATCH,
    ParseStats,
    UploadTooLargeError,
    stream_csv_chunks,
    stream_jsonl_chunks,
)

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
    content: bytes | None = None,
    stream: BinaryIO | None = None,
    source_type: SourceType,
    source_name: str | None = None,
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
    max_records: int = MAX_RECORDS_PER_BATCH,
    max_record_chars: int = MAX_RECORD_CHARS,
) -> IngestUploadResponse:
    """Validate, stream-parse, and transactionally persist an uploaded CSV or JSONL log file."""
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext or 'none'}'. Allowed: .csv, .jsonl, .ndjson",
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

    if stream is None:
        if content is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is empty.",
            )
        if len(content) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is empty.",
            )
        if len(content) > max_upload_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Uploaded file exceeds maximum allowed size of {max_upload_bytes} bytes (10 MB).",
            )
        source_stream: BinaryIO = io.BytesIO(content)
    else:
        if source_stream_size := (
            stream.seek(0, io.SEEK_END) if getattr(stream, "seekable", lambda: False)() else None
        ):
            stream.seek(0)
            if source_stream_size > max_upload_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=f"Uploaded file exceeds maximum allowed size of {max_upload_bytes} bytes (10 MB).",
                )
        elif getattr(stream, "seekable", lambda: False)():
            stream.seek(0)
        source_stream = stream

    bounded_stream = BoundedBinaryReader(source_stream, max_upload_bytes)
    stats = ParseStats()
    batch_id = uuid4()
    batch = IngestionBatch(
        id=batch_id,
        filename=safe_name,
        source_type=source_type.value,
        total_records=0,
        parsed_records=0,
        failed_records=0,
    )

    chunk_iter = (
        stream_csv_chunks(
            bounded_stream,
            source_type=source_type,
            source_name=effective_source_name,
            stats=stats,
            chunk_size=CHUNK_SIZE,
            max_records=max_records,
            max_record_chars=max_record_chars,
        )
        if ext == ".csv"
        else stream_jsonl_chunks(
            bounded_stream,
            source_type=source_type,
            source_name=effective_source_name,
            stats=stats,
            chunk_size=CHUNK_SIZE,
            max_records=max_records,
            max_record_chars=max_record_chars,
        )
    )

    try:
        db.add(batch)
        db.flush()

        for chunk in chunk_iter:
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
            db.flush()

        if bounded_stream.bytes_read == 0:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is empty.",
            )

        if stats.total_records == 0:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file contains no log records.",
            )

        batch.total_records = stats.total_records
        batch.parsed_records = stats.parsed_records
        batch.failed_records = stats.failed_records
        db.commit()
    except UploadTooLargeError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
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
        total_records=stats.total_records,
        parsed_records=stats.parsed_records,
        failed_records=stats.failed_records,
        errors=stats.errors,
    )
