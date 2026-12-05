from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel

ReputationLevel = Literal["malicious", "suspicious", "benign", "unknown"]


class IncidentEnrichResponse(BaseModel):
    """Response returned after enriching an incident's primary IP indicator."""

    incident_id: UUID
    indicator: str | None = None
    reputation: ReputationLevel
    confidence_score: float
    source: str
    is_synthetic_test: bool
    cache_hit: bool
    ti_bonus_points: int
    risk_score: int
    risk_breakdown: dict[str, Any]
    warnings: list[str] = []


class MitreTechniqueMapping(BaseModel):
    """Evidence-backed candidate MITRE ATT&CK technique mapping."""

    technique_id: str
    name: str
    tactic: str
    context_status: Literal["candidate_analyst_context"] = "candidate_analyst_context"
    observed_evidence: dict[str, Any]
    rationale: str
    limitations: str


class UnmappedAlertReason(BaseModel):
    """Explanation when an alert's evidence is insufficient or conflicting for MITRE mapping."""

    alert_id: UUID
    detector_name: str
    reason: str


class IncidentMitreResponse(BaseModel):
    """Response returned after evidence-based MITRE ATT&CK mapping for an incident."""

    incident_id: UUID
    catalog_version: str
    disclaimer: str
    mitre_tactics: list[str]
    mitre_techniques: list[MitreTechniqueMapping]
    unmapped_alerts: list[UnmappedAlertReason] = []
