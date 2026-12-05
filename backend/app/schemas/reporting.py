from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class DashboardSummaryResponse(BaseModel):
    """Exact database aggregate counts for the SOC dashboard."""

    total_batches: int
    total_events: int
    total_alerts: int
    total_incidents: int
    alerts_by_severity: dict[str, int]
    alerts_by_detector_type: dict[str, int]
    alerts_by_disposition: dict[str, int] = Field(default_factory=dict)
    incidents_by_status: dict[str, int]
    incidents_by_severity: dict[str, int]


class IncidentReportJson(BaseModel):
    """Structured, evidence-grounded incident investigation report."""

    report_generated_at: datetime
    incident_id: UUID
    title: str
    status: str
    severity: str
    entity_key: str
    primary_src_ip: str | None = None
    primary_username: str | None = None
    first_seen: datetime
    last_seen: datetime
    observed_facts: dict[str, Any]
    derived_risk: dict[str, Any]
    threat_intelligence: dict[str, Any]
    mitre_context: dict[str, Any]
    analyst_triage: dict[str, Any]
    limitations_and_disclaimers: list[str]
