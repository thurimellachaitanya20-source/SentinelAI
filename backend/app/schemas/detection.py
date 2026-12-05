from datetime import datetime
from enum import Enum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class DetectorType(str, Enum):
    """Explicit separation between network-flow ML and authentication rules."""

    ML_NIDS = "ml_nids"
    RULE_AUTH = "rule_auth"


class AlertSeverity(str, Enum):
    """Alert severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertDisposition(str, Enum):
    """Analyst review dispositions for detection alerts."""

    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    NEEDS_REVIEW = "needs_review"


class AlertRead(BaseModel):
    """Read schema for persisted detection alerts."""

    id: UUID
    dedup_key: str
    batch_id: UUID | None = None
    event_id: UUID | None = None
    detector_type: DetectorType
    detector_name: str
    title: str
    description: str
    severity: AlertSeverity
    confidence: float
    evidence: dict[str, Any]
    disposition: AlertDisposition = AlertDisposition.NEEDS_REVIEW
    analyst_rationale: str | None = None
    reviewed_at: datetime | None = None
    created_at: datetime

    @field_validator("disposition", mode="before")
    @classmethod
    def _default_disposition_if_none(cls, value: Any) -> Any:
        return AlertDisposition.NEEDS_REVIEW if value is None else value

    model_config = ConfigDict(from_attributes=True)


class AlertReviewHistoryRead(BaseModel):
    """Read schema for append-only alert review history entries."""

    id: UUID
    alert_id: UUID
    previous_disposition: AlertDisposition
    new_disposition: AlertDisposition
    previous_rationale: str | None = None
    new_rationale: str | None = None
    changed_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AlertDetailRead(AlertRead):
    """Detailed alert view including chronological analyst review audit history."""

    review_history: list[AlertReviewHistoryRead] = []


class AlertReviewRequest(BaseModel):
    """Request body for PATCH /api/v1/alerts/{alert_id}/review."""

    disposition: AlertDisposition
    analyst_rationale: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def validate_rationale_rules(self) -> "AlertReviewRequest":
        if self.analyst_rationale is not None and "\x00" in self.analyst_rationale:
            raise ValueError("analyst_rationale must not contain NUL bytes.")
        cleaned = self.analyst_rationale.strip() if self.analyst_rationale is not None else None
        self.analyst_rationale = cleaned or None
        if (
            self.disposition in (AlertDisposition.TRUE_POSITIVE, AlertDisposition.FALSE_POSITIVE)
            and not self.analyst_rationale
        ):
            raise ValueError(
                "analyst_rationale is required when disposition is true_positive or false_positive."
            )
        return self


class DetectRunRequest(BaseModel):
    """Request body for POST /api/v1/detect/run."""

    batch_id: UUID | None = None
    run_ml: bool = True
    run_rules: bool = True


class DetectRunResponse(BaseModel):
    """Summary returned after running ML and/or rule detection."""

    batch_id: UUID | None = None
    events_evaluated: int
    ml_alerts_created: int
    rule_alerts_created: int
    duplicates_skipped: int
    skipped_events: int
    ml_status: Literal["loaded", "unavailable", "disabled"]
    warnings: list[str] = []


class PaginatedAlertsResponse(BaseModel):
    """Paginated list of detection alerts with full-filtered-set disposition counts."""

    items: list[AlertRead]
    total: int
    limit: int
    offset: int
    disposition_counts: dict[str, int] = Field(
        default_factory=lambda: {
            "true_positive": 0,
            "false_positive": 0,
            "needs_review": 0,
        }
    )


class ModelMetadataResponse(BaseModel):
    """Safe runtime metadata for the active NIDS ML detector."""

    model_name: str
    status: Literal["loaded", "unavailable"]
    training_data_origin: str
    duration_unit: str
    expected_features: list[str]
    feature_count: int
    confidence_threshold: float
    schema_verified: bool
    experimental_cicids2017_integrated: bool
    warning: str | None = None
    note: str
