import csv
import io
import json
import math
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from pydantic import ValidationError

from app.schemas.event import EventOutcome, NormalizedEventCreate, SourceType
from app.schemas.ingest import IngestErrorItem

MAX_ERROR_DETAILS = 50
MAX_RAW_PREVIEW_CHARS = 180
MAX_RECORDS_PER_BATCH = 50_000
MAX_RECORD_CHARS = 65_536  # 64 KiB character limit per individual log record

STANDARD_CSES_FIELDS = {
    "timestamp",
    "source_type",
    "source_name",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "username",
    "hostname",
    "event_action",
    "outcome",
    "ml_features",
    "raw_log",
}


class UploadTooLargeError(Exception):
    """Raised when an uploaded stream exceeds MAX_UPLOAD_BYTES."""


class BoundedBinaryReader(io.RawIOBase):
    """Stream wrapper that counts bytes read and fails fast past max_bytes."""

    def __init__(self, stream: BinaryIO, max_bytes: int) -> None:
        self._stream = stream
        self._max_bytes = max_bytes
        self.bytes_read = 0

    def readable(self) -> bool:
        return True

    def readinto(self, b: bytearray | memoryview) -> int:
        chunk = self._stream.read(len(b))
        if not chunk:
            return 0
        n = len(chunk)
        self.bytes_read += n
        if self.bytes_read > self._max_bytes:
            raise UploadTooLargeError(
                f"Uploaded file exceeds maximum allowed size of {self._max_bytes} bytes (10 MB)."
            )
        b[:n] = chunk
        return n


@dataclass
class ParseStats:
    """Running ingestion counters and bounded line-level error list."""

    total_records: int = 0
    parsed_records: int = 0
    failed_records: int = 0
    errors: list[IngestErrorItem] = field(default_factory=list)


@dataclass
class ParseResult:
    """Result of parsing an uploaded CSV or JSONL log file."""

    events: list[NormalizedEventCreate] = field(default_factory=list)
    total_records: int = 0
    parsed_records: int = 0
    failed_records: int = 0
    errors: list[IngestErrorItem] = field(default_factory=list)


def _truncate_preview(raw_text: str) -> str:
    cleaned = raw_text.strip().replace("\r", " ").replace("\n", " ")
    if len(cleaned) <= MAX_RAW_PREVIEW_CHARS:
        return cleaned
    return f"{cleaned[:MAX_RAW_PREVIEW_CHARS]}..."


def _format_validation_error(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        first = exc.errors()[0]
        loc = ".".join(str(part) for part in first.get("loc", ()))
        msg = first.get("msg", "Validation error")
        return f"{loc}: {msg}" if loc else msg
    return str(exc)


def _record_error(stats: ParseStats, line_number: int, exc: Exception, raw_text: str) -> None:
    stats.failed_records += 1
    if len(stats.errors) < MAX_ERROR_DETAILS:
        stats.errors.append(
            IngestErrorItem(
                line_number=line_number,
                error=_format_validation_error(exc),
                raw_preview=_truncate_preview(raw_text),
            )
        )


def _coerce_optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text != "" else None


def _coerce_optional_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("Boolean value is not valid for an integer field.")
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if text == "":
        return None
    return int(text)


def _validate_ml_features_dict(raw_dict: dict[str, Any]) -> dict[str, float | int] | None:
    cleaned: dict[str, float | int] = {}
    for key, val in raw_dict.items():
        if not isinstance(key, str) or not key.strip() or "\x00" in key:
            raise ValueError("ml_features keys must be non-empty strings without NUL bytes.")
        if val is None or isinstance(val, bool):
            raise ValueError(f"ml_features.{key} must be a finite number.")
        num = float(val)
        if not math.isfinite(num):
            raise ValueError(f"ml_features.{key} must be a finite number.")
        cleaned[key.strip()] = int(num) if isinstance(val, int) else num
    return cleaned or None


def _contains_nul(value: Any) -> bool:
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(_contains_nul(k) or _contains_nul(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_nul(v) for v in value)
    return False


def _normalize_dict_record(
    record: dict[str, Any],
    *,
    source_type: SourceType,
    source_name: str,
) -> NormalizedEventCreate:
    if None in record:
        raise ValueError("CSV row contains more columns than the header defines.")
    if _contains_nul(record):
        raise ValueError("Log record contains unsupported NUL (0x00) byte.")

    ml_features = record.get("ml_features")
    if isinstance(ml_features, str):
        ml_features_text = ml_features.strip()
        if ml_features_text:
            parsed_ml = json.loads(ml_features_text)
            if not isinstance(parsed_ml, dict):
                raise ValueError("ml_features JSON string must decode to an object.")
            ml_features = _validate_ml_features_dict(parsed_ml)
        else:
            ml_features = None
    elif isinstance(ml_features, dict):
        ml_features = _validate_ml_features_dict(ml_features)
    elif ml_features is not None:
        raise ValueError("ml_features must be a JSON object or null.")
    elif ml_features is None:
        # Collect extra numeric columns (e.g., from NIDS flow CSVs) into ml_features
        extra_features: dict[str, float | int] = {}
        for key, val in record.items():
            if not isinstance(key, str):
                continue
            clean_key = key.strip()
            if not clean_key or clean_key in STANDARD_CSES_FIELDS or val is None:
                continue
            val_str = str(val).strip()
            if val_str == "":
                continue
            try:
                num = float(val_str)
                if not math.isfinite(num):
                    continue
                extra_features[clean_key] = (
                    int(num) if num.is_integer() and "." not in val_str else num
                )
            except ValueError:
                continue
        ml_features = extra_features or None

    outcome_raw = _coerce_optional_str(record.get("outcome"))
    outcome = outcome_raw.lower() if outcome_raw else EventOutcome.UNKNOWN

    return NormalizedEventCreate(
        timestamp=record.get("timestamp"),
        source_type=source_type,
        source_name=_coerce_optional_str(record.get("source_name")) or source_name,
        src_ip=_coerce_optional_str(record.get("src_ip")),
        src_port=_coerce_optional_int(record.get("src_port")),
        dst_ip=_coerce_optional_str(record.get("dst_ip")),
        dst_port=_coerce_optional_int(record.get("dst_port")),
        protocol=_coerce_optional_str(record.get("protocol")),
        username=_coerce_optional_str(record.get("username")),
        hostname=_coerce_optional_str(record.get("hostname")),
        event_action=_coerce_optional_str(record.get("event_action")) or "",
        outcome=outcome,
        ml_features=ml_features,
        raw_log=record.get("raw_log") or record,
    )


def _check_record_count(stats: ParseStats, max_records: int) -> None:
    if stats.total_records > max_records:
        raise ValueError(
            f"Uploaded file exceeds maximum allowed record count of {max_records}."
        )


def stream_jsonl_chunks(
    stream: BinaryIO,
    *,
    source_type: SourceType,
    source_name: str,
    stats: ParseStats,
    chunk_size: int = 500,
    max_records: int = MAX_RECORDS_PER_BATCH,
    max_record_chars: int = MAX_RECORD_CHARS,
) -> Iterator[list[NormalizedEventCreate]]:
    """Stream JSONL records in bounded chunks without materializing the full file."""
    text_stream = io.TextIOWrapper(io.BufferedReader(stream), encoding="utf-8", errors="strict")
    chunk: list[NormalizedEventCreate] = []
    line_number = 0
    try:
        while True:
            try:
                line = text_stream.readline(max_record_chars + 2)
            except UnicodeDecodeError as exc:
                raise ValueError("Uploaded JSONL file must be valid UTF-8 text.") from exc
            if line == "":
                break
            line_number += 1
            stripped_nl = line.rstrip("\r\n")
            if len(stripped_nl) > max_record_chars or (
                not line.endswith(("\n", "\r")) and len(line) > max_record_chars
            ):
                raise ValueError(
                    f"Log record at line {line_number} exceeds maximum allowed size of {max_record_chars} characters."
                )
            if not stripped_nl.strip():
                continue

            stats.total_records += 1
            _check_record_count(stats, max_records)
            try:
                parsed = json.loads(stripped_nl)
                if not isinstance(parsed, dict):
                    raise ValueError("JSONL line must be a JSON object.")
                event = _normalize_dict_record(
                    parsed, source_type=source_type, source_name=source_name
                )
                chunk.append(event)
                stats.parsed_records += 1
            except Exception as exc:
                _record_error(stats, line_number, exc, stripped_nl)

            if len(chunk) >= chunk_size:
                yield chunk
                chunk = []

        if chunk:
            yield chunk
    finally:
        text_stream.detach()


def stream_csv_chunks(
    stream: BinaryIO,
    *,
    source_type: SourceType,
    source_name: str,
    stats: ParseStats,
    chunk_size: int = 500,
    max_records: int = MAX_RECORDS_PER_BATCH,
    max_record_chars: int = MAX_RECORD_CHARS,
) -> Iterator[list[NormalizedEventCreate]]:
    """Stream CSV rows in bounded chunks without materializing the full file."""
    text_stream = io.TextIOWrapper(
        io.BufferedReader(stream), encoding="utf-8-sig", errors="strict", newline=""
    )
    chunk: list[NormalizedEventCreate] = []
    try:
        reader = csv.DictReader(text_stream)
        try:
            fieldnames = reader.fieldnames
        except UnicodeDecodeError as exc:
            raise ValueError("Uploaded CSV file must be valid UTF-8 text.") from exc
        except csv.Error as exc:
            raise ValueError(f"Malformed CSV header: {exc}") from exc

        if not fieldnames:
            raise ValueError("Uploaded CSV file is missing a header row.")
        cleaned_headers = [name.strip() if name is not None else "" for name in fieldnames]
        if any(name == "" for name in cleaned_headers):
            raise ValueError("Uploaded CSV file contains an empty column header.")
        if sum(len(name) for name in cleaned_headers) > max_record_chars:
            raise ValueError(
                f"CSV header exceeds maximum allowed size of {max_record_chars} characters."
            )
        reader.fieldnames = cleaned_headers

        line_number = 1
        while True:
            line_number += 1
            try:
                row = next(reader)
            except StopIteration:
                break
            except UnicodeDecodeError as exc:
                raise ValueError("Uploaded CSV file must be valid UTF-8 text.") from exc
            except csv.Error as exc:
                raise ValueError(f"Malformed CSV record at line {line_number}: {exc}") from exc

            # Skip completely empty rows
            if all((v is None or str(v).strip() == "") for v in row.values()):
                continue

            row_chars = sum(
                len(str(k)) + len(str(v))
                for k, v in row.items()
                if k is not None and v is not None
            )
            if None in row and isinstance(row[None], list):
                row_chars += sum(len(str(extra)) for extra in row[None])
            if row_chars > max_record_chars:
                raise ValueError(
                    f"Log record at line {line_number} exceeds maximum allowed size of {max_record_chars} characters."
                )

            stats.total_records += 1
            _check_record_count(stats, max_records)
            try:
                event = _normalize_dict_record(
                    row, source_type=source_type, source_name=source_name
                )
                chunk.append(event)
                stats.parsed_records += 1
            except Exception as exc:
                _record_error(stats, line_number, exc, json.dumps(row))

            if len(chunk) >= chunk_size:
                yield chunk
                chunk = []

        if chunk:
            yield chunk
    finally:
        text_stream.detach()


def parse_jsonl(raw_bytes: bytes, *, source_type: SourceType, source_name: str) -> ParseResult:
    """Parse JSONL bytes into a ParseResult (delegating to streaming parser)."""
    stats = ParseStats()
    events: list[NormalizedEventCreate] = []
    for chunk in stream_jsonl_chunks(
        io.BytesIO(raw_bytes), source_type=source_type, source_name=source_name, stats=stats
    ):
        events.extend(chunk)
    return ParseResult(
        events=events,
        total_records=stats.total_records,
        parsed_records=stats.parsed_records,
        failed_records=stats.failed_records,
        errors=stats.errors,
    )


def parse_csv(raw_bytes: bytes, *, source_type: SourceType, source_name: str) -> ParseResult:
    """Parse CSV bytes into a ParseResult (delegating to streaming parser)."""
    stats = ParseStats()
    events: list[NormalizedEventCreate] = []
    for chunk in stream_csv_chunks(
        io.BytesIO(raw_bytes), source_type=source_type, source_name=source_name, stats=stats
    ):
        events.extend(chunk)
    return ParseResult(
        events=events,
        total_records=stats.total_records,
        parsed_records=stats.parsed_records,
        failed_records=stats.failed_records,
        errors=stats.errors,
    )
