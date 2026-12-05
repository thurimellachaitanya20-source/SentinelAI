from sqlalchemy.exc import OperationalError

from app.db.session import get_db
from app.main import app


class HealthyStubSession:
    """Isolated test session simulating a reachable PostgreSQL database."""

    def __init__(self) -> None:
        self.executed_sql: list[str] = []

    def execute(self, statement):
        self.executed_sql.append(str(statement))
        return 1


class UnhealthyStubSession:
    """Isolated test session simulating an unreachable PostgreSQL database."""

    def execute(self, statement):
        raise OperationalError("SELECT 1", {}, Exception("connection refused"))


def test_health_returns_200_when_database_reachable(client):
    stub = HealthyStubSession()

    def override_get_db():
        yield stub

    app.dependency_overrides[get_db] = override_get_db

    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "healthy"
    assert body["database"] == "connected"
    assert body["milestone"] == "M1"
    assert stub.executed_sql == ["SELECT 1"]


def test_health_returns_503_when_database_unavailable(client):
    stub = UnhealthyStubSession()

    def override_get_db():
        yield stub

    app.dependency_overrides[get_db] = override_get_db

    response = client.get("/health")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["database"] == "unavailable"
    assert body["detail"] == "Database connectivity check failed."
