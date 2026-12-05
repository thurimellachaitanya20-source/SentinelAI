from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.copilot import CopilotRequest, CopilotResponse
from app.services.copilot.service import ask_copilot

router = APIRouter(prefix="/incidents", tags=["copilot"])


@router.post("/{incident_id}/copilot", response_model=CopilotResponse)
def incident_copilot_endpoint(
    incident_id: UUID,
    payload: CopilotRequest,
    db: Session = Depends(get_db),
) -> CopilotResponse:
    """Answer an analyst question about a specific incident using retrieved evidence and playbooks."""
    return ask_copilot(db, incident_id=incident_id, question=payload.question)
