from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator


class CopilotRequest(BaseModel):
    """Analyst question request for POST /api/v1/incidents/{incident_id}/copilot."""

    question: str = Field(..., min_length=3, max_length=1000)

    @field_validator("question")
    @classmethod
    def _validate_clean_question(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("question must not contain NUL bytes.")
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("question must contain at least 3 non-whitespace characters.")
        return cleaned


class CopilotCitation(BaseModel):
    """Verified citation pointing to an exact SentinelAI record or curated playbook."""

    record_type: Literal["incident", "alert", "event", "playbook"]
    record_id: str
    field: str
    detail: str


class CopilotResponse(BaseModel):
    """Grounded AI SOC Copilot response with verified backend citations."""

    incident_id: UUID
    question: str
    provider_used: Literal["local_grounded", "gemini"]
    answer: str
    observed_evidence_summary: list[str]
    citations: list[CopilotCitation]
    insufficient_evidence: bool
    warnings: list[str] = []
