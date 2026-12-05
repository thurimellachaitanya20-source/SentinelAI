from typing import Literal

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Response schema for GET /health."""

    status: Literal["healthy", "degraded"]
    service: str
    environment: str
    milestone: str
    database: Literal["connected", "unavailable"]
    detail: str | None = None
