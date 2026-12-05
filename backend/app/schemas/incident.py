from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.detection import AlertRead, AlertSeverity


class IncidentStatus(str, Enum):
    """Analyst triage workflow states for correlated incidents."""

    NEW = "new"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class RiskBreakdown(BaseModel):
    """Transparent component breakdown of the 0-100 heuristic triage risk score."""

    score_type: str = "heuristic_triage_score_not_probability"
    severity_points: int
    volume_points: int
    corroboration_points: int
    confidence_points: int
    ti_bonus_points: int
    raw_total: int
    clamped_score: int


class IncidentRead(BaseModel):
    """Read schema for correlated incidents."""

    id: UUID
    dedup_key: str
    entity_key: str
    title: str
    status: IncidentStatus
    severity: AlertSeverity
    risk_score: int = Field(..., ge=0, le=100)
    risk_breakdown: dict[str, Any]
    primary_src_ip: str | None = None
    primary_username: str | None = None
    alert_count: int
    first_seen: datetime
    last_seen: datetime
    analyst_notes: str | None = None
    mitre_tactics: list[Any] = []
    mitre_techniques: list[Any] = []
    threat_intel_summary: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentDetailRead(IncidentRead):
    """Detailed incident view including linked alerts."""

    alerts: list[AlertRead] = []


class IncidentUpdateRequest(BaseModel):
    """Triage update request for PATCH /api/v1/incidents/{incident_id}."""

    status: IncidentStatus | None = None
    analyst_notes: str | None = Field(default=None, max_length=4000)


class CorrelateRequest(BaseModel):
    """Optional request body for POST /api/v1/incidents/correlate."""

    batch_id: UUID | None = None


class CorrelateResponse(BaseModel):
    """Summary returned after running deterministic alert correlation."""

    batch_id: UUID | None = None
    alerts_evaluated: int
    incidents_created: int
    incidents_updated: int
    alerts_linked: int
    already_correlated_skipped: int


class PaginatedIncidentsResponse(BaseModel):
    """Paginated list of correlated incidents."""

    items: list[IncidentRead]
    total: int
    limit: int
    offset: int
