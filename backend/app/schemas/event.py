from datetime import datetime
from enum import Enum
from ipaddress import IPv4Address, IPv6Address
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class SourceType(str, Enum):
    """Supported log source categories in the Common Security Event Schema."""

    NIDS_FLOW = "nids_flow"
    AUTH = "auth"
    LINUX_SYS = "linux_sys"
    WINDOWS_SEC = "windows_sec"
    FIREWALL = "firewall"


class EventOutcome(str, Enum):
    """Normalized outcome of a security event."""

    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


IPAddress = IPv4Address | IPv6Address


class NormalizedEventCreate(BaseModel):
    """Common Security Event Schema (CSES) for normalized log ingestion."""

    timestamp: datetime
    source_type: SourceType
    source_name: str = Field(..., min_length=1, max_length=128)
    src_ip: IPAddress | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: IPAddress | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=32)
    username: str | None = Field(default=None, max_length=128)
    hostname: str | None = Field(default=None, max_length=255)
    event_action: str = Field(..., min_length=1, max_length=128)
    outcome: EventOutcome = EventOutcome.UNKNOWN
    ml_features: dict[str, float | int] | None = None
    raw_log: dict[str, Any] | str


class NormalizedEventRead(NormalizedEventCreate):
    """Read schema returned for persisted normalized events."""

    id: UUID
    batch_id: UUID | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
