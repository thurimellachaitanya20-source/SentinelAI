from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env."""

    app_name: str = "SentinelAI"
    app_env: str = "development"
    api_v1_prefix: str = "/api/v1"
    database_url: str = "postgresql+psycopg://postgres:postgres@localhost:5432/sentinelai"
    cors_origins: str = "http://localhost:5173"
    ml_model_path: str = "../ml/artifacts/nids_rf_v1.joblib"
    ml_confidence_threshold: float = Field(default=0.5, ge=0.0, le=1.0)
    ti_provider: Literal["local", "abuseipdb"] = "local"
    ti_cache_ttl_hours: int = Field(default=24, ge=1, le=720)
    ti_request_timeout_seconds: float = Field(default=5.0, gt=0.0, le=60.0)
    abuseipdb_api_key: str | None = None
    copilot_provider: Literal["local_grounded", "gemini"] = "local_grounded"
    copilot_timeout_seconds: float = Field(default=10.0, gt=0.0, le=60.0)
    gemini_api_key: str | None = None

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


settings = Settings()
