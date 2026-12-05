from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.db.session import get_db
from app.schemas.health import HealthResponse

router = APIRouter(tags=["health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    responses={
        status.HTTP_200_OK: {"model": HealthResponse},
        status.HTTP_503_SERVICE_UNAVAILABLE: {"model": HealthResponse},
    },
)
def health_check(db: Session = Depends(get_db)) -> HealthResponse | JSONResponse:
    """Verify application readiness and PostgreSQL connectivity via SELECT 1."""
    try:
        db.execute(text("SELECT 1"))
        return HealthResponse(
            status="healthy",
            service=settings.app_name,
            environment=settings.app_env,
            milestone="M1",
            database="connected",
        )
    except SQLAlchemyError:
        payload = HealthResponse(
            status="degraded",
            service=settings.app_name,
            environment=settings.app_env,
            milestone="M1",
            database="unavailable",
            detail="Database connectivity check failed.",
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )
