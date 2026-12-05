from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

from fastapi import HTTPException, status
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import linear_kernel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Alert, Incident, IncidentAlert, NormalizedEvent


@dataclass
class PlaybookSnippet:
    """Curated playbook document retrieved via TF-IDF similarity."""

    doc_name: str
    content: str
    score: float


@dataclass
class RetrievedContext:
    """All SentinelAI records and curated playbooks retrieved for an incident query."""

    incident: Incident
    alerts: list[Alert]
    events: list[NormalizedEvent]
    playbooks: list[PlaybookSnippet]
    valid_record_ids: set[str] = field(default_factory=set)


def _collect_event_ids(alerts: list[Alert]) -> list[UUID]:
    ids: set[UUID] = set()
    for alert in alerts:
        if alert.event_id is not None:
            ids.add(alert.event_id)
        if isinstance(alert.evidence, dict):
            raw_ids = alert.evidence.get("event_ids")
            if isinstance(raw_ids, list):
                for raw_id in raw_ids:
                    try:
                        ids.add(UUID(str(raw_id)))
                    except (TypeError, ValueError):
                        continue
    return list(ids)


def retrieve_playbooks(
    question: str,
    *,
    docs_dir: Path | None = None,
    top_k: int = 2,
) -> list[PlaybookSnippet]:
    """Use TF-IDF strictly to retrieve relevant curated playbook snippets."""
    if docs_dir is None:
        repo_root = Path(__file__).resolve().parents[4]
        docs_dir = repo_root / "data" / "rag_docs"
    if not docs_dir.exists():
        return []

    doc_files = sorted(docs_dir.glob("*.md"))
    if not doc_files:
        return []

    names = [p.name for p in doc_files]
    texts = [p.read_text(encoding="utf-8") for p in doc_files]

    vectorizer = TfidfVectorizer(stop_words="english")
    matrix = vectorizer.fit_transform(texts + [question])
    doc_vectors = matrix[:-1]
    query_vector = matrix[-1]

    sims = linear_kernel(query_vector, doc_vectors).flatten()
    ranked_indices = sims.argsort()[::-1][:top_k]

    snippets: list[PlaybookSnippet] = []
    for idx in ranked_indices:
        score = float(sims[idx])
        if score > 0.0:
            snippets.append(
                PlaybookSnippet(doc_name=names[idx], content=texts[idx].strip(), score=round(score, 4))
            )

    if not snippets:
        # Provide general guidance as fallback curated context when query terms don't overlap
        for name, text in zip(names, texts):
            if "general" in name.lower():
                snippets.append(PlaybookSnippet(doc_name=name, content=text.strip(), score=0.0))
                break

    return snippets


def retrieve_incident_context(
    db: Session,
    *,
    incident_id: UUID,
    question: str,
    docs_dir: Path | None = None,
) -> RetrievedContext:
    """Retrieve exact incident, alert, event, and curated playbook records from PostgreSQL and disk."""
    incident = db.scalar(select(Incident).where(Incident.id == incident_id))
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    alerts = list(
        db.scalars(
            select(Alert)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
            .order_by(Alert.created_at.asc(), Alert.id.asc())
        ).all()
    )

    event_ids = _collect_event_ids(alerts)
    events: list[NormalizedEvent] = []
    if event_ids:
        events = list(
            db.scalars(
                select(NormalizedEvent)
                .where(NormalizedEvent.id.in_(event_ids))
                .order_by(NormalizedEvent.timestamp.asc(), NormalizedEvent.id.asc())
            ).all()
        )

    playbooks = retrieve_playbooks(question, docs_dir=docs_dir, top_k=2)

    valid_ids: set[str] = {str(incident.id)}
    valid_ids.update(str(a.id) for a in alerts)
    valid_ids.update(str(e.id) for e in events)
    valid_ids.update(p.doc_name for p in playbooks)

    return RetrievedContext(
        incident=incident,
        alerts=alerts,
        events=events,
        playbooks=playbooks,
        valid_record_ids=valid_ids,
    )
