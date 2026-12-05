import csv
import io
import json
import math
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from app.schemas.event import EventOutcome, NormalizedEventCreate, SourceType
from app.schemas.ingest import IngestErrorItem

MAX_ERROR_DETAILS = 50
MAX_RAW_PREVIEW_CHARS = 180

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


def _record_error(result: ParseResult, line_number: int, exc: Exception, raw_text: str) -> None:
    result.failed_records += 1
    if len(result.errors) < MAX_ERROR_DETAILS:
        result.errors.append(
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


def parse_jsonl(raw_bytes: bytes, *, source_type: SourceType, source_name: str) -> ParseResult:
    """Parse JSONL content line by line. Every non-empty line counts toward total_records."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Uploaded JSONL file must be valid UTF-8 text.") from exc

    result = ParseResult()
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        result.total_records += 1
        try:
            parsed = json.loads(line)
            if not isinstance(parsed, dict):
                raise ValueError("JSONL line must be a JSON object.")
            event = _normalize_dict_record(
                parsed, source_type=source_type, source_name=source_name
            )
            result.events.append(event)
            result.parsed_records += 1
        except Exception as exc:
            _record_error(result, line_number, exc, line)
    return result


def parse_csv(raw_bytes: bytes, *, source_type: SourceType, source_name: str) -> ParseResult:
    """Parse CSV content row by row. Every data row after the header counts toward total_records."""
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("Uploaded CSV file must be valid UTF-8 text.") from exc

    stream = io.StringIO(text)
    reader = csv.DictReader(stream)
    if not reader.fieldnames:
        raise ValueError("Uploaded CSV file is missing a header row.")
    reader.fieldnames = [name.strip() if name is not None else "" for name in reader.fieldnames]
    if any(name == "" for name in reader.fieldnames):
        raise ValueError("Uploaded CSV file contains an empty column header.")

    result = ParseResult()
    for line_number, row in enumerate(reader, start=2):
        # Skip completely empty rows
        if all((v is None or str(v).strip() == "") for v in row.values()):
            continue
        result.total_records += 1
        try:
            event = _normalize_dict_record(
                row, source_type=source_type, source_name=source_name
            )
            result.events.append(event)
            result.parsed_records += 1
        except Exception as exc:
            _record_error(result, line_number, exc, json.dumps(row))
    return result
