import base64
import binascii
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Resolve backend/.env regardless of the working directory used to launch uvicorn/alembic/pytest.
BACKEND_DIR = Path(__file__).resolve().parents[2]
ENV_FILE = BACKEND_DIR / ".env"


class Settings(BaseSettings):
    """Application settings loaded from environment variables and backend/.env."""

    APP_NAME: str = "RelayOps API"
    ENVIRONMENT: str = "development"
    APP_DEBUG: bool = False

    DATABASE_URL: str = Field(..., min_length=1)
    DB_POOL_SIZE: int = Field(default=5, ge=1)
    DB_MAX_OVERFLOW: int = Field(default=10, ge=0)
    DB_ECHO: bool = False

    JWT_SECRET_KEY: str = Field(..., min_length=32)
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=30, ge=1)

    SIGNING_SECRET_ENCRYPTION_KEY: str = Field(..., min_length=43)
    MAX_EVENT_PAYLOAD_BYTES: int = Field(default=262144, ge=1)

    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_EVENT_QUEUE: str = "event-processing"
    CELERY_VISIBILITY_TIMEOUT_SECONDS: int = Field(default=300, ge=60)
    CELERY_TASK_SOFT_TIME_LIMIT_SECONDS: int = Field(default=60, ge=1)
    CELERY_TASK_HARD_TIME_LIMIT_SECONDS: int = Field(default=90, ge=1)
    WORKER_TASK_MAX_RETRIES: int = Field(default=5, ge=0)
    WORKER_TASK_RETRY_MAX_SECONDS: int = Field(default=60, ge=1)
    EVENT_PROCESSING_LEASE_SECONDS: int = Field(default=180, ge=30)
    DELIVERY_MAX_ATTEMPTS: int = Field(default=8, ge=1)
    DELIVERY_HTTP_DEADLINE_SECONDS: int = Field(default=20, ge=1)
    DELIVERY_RECOVERY_POLL_INTERVAL_SECONDS: int = Field(default=5, ge=1)
    DELIVERY_RECOVERY_MARGIN_SECONDS: int = Field(default=30, ge=1)
    DELIVERY_LEASE_SECONDS: int = Field(default=180, ge=5)
    DELIVERY_RETRY_BASE_SECONDS: int = Field(default=1, ge=1)
    DELIVERY_RETRY_MAX_SECONDS: int = Field(default=900, ge=1)
    OUTBOX_POLL_INTERVAL_SECONDS: float = Field(default=1.0, gt=0)
    OUTBOX_BATCH_SIZE: int = Field(default=50, ge=1, le=1000)
    OUTBOX_CLAIM_LEASE_SECONDS: int = Field(default=60, ge=5)
    OUTBOX_RETRY_BASE_SECONDS: int = Field(default=1, ge=1)
    OUTBOX_RETRY_MAX_SECONDS: int = Field(default=300, ge=1)
    OUTBOX_RECONCILE_AFTER_SECONDS: int = Field(default=60, ge=1)

    @field_validator("SIGNING_SECRET_ENCRYPTION_KEY")
    @classmethod
    def validate_encryption_key(cls, value: str) -> str:
        try:
            decoded = base64.urlsafe_b64decode(value.encode("ascii"))
        except (ValueError, binascii.Error) as exc:
            raise ValueError("SIGNING_SECRET_ENCRYPTION_KEY must be valid base64url") from exc
        if len(decoded) != 32:
            raise ValueError("SIGNING_SECRET_ENCRYPTION_KEY must decode to exactly 32 bytes")
        return value

    @model_validator(mode="after")
    def validate_delivery_time_limits(self) -> "Settings":
        """Keep future HTTP execution within its worker lease with recovery slack."""
        if self.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS >= self.CELERY_TASK_HARD_TIME_LIMIT_SECONDS:
            raise ValueError("CELERY_TASK_SOFT_TIME_LIMIT_SECONDS must be below the hard time limit")
        if self.DELIVERY_HTTP_DEADLINE_SECONDS >= self.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS:
            raise ValueError("DELIVERY_HTTP_DEADLINE_SECONDS must be below the Celery soft time limit")
        minimum_recovery_margin = 2 * self.DELIVERY_RECOVERY_POLL_INTERVAL_SECONDS
        if self.DELIVERY_RECOVERY_MARGIN_SECONDS < minimum_recovery_margin:
            raise ValueError(
                "DELIVERY_RECOVERY_MARGIN_SECONDS must cover at least two recovery poll intervals"
            )
        minimum_lease = (
            self.CELERY_TASK_HARD_TIME_LIMIT_SECONDS + self.DELIVERY_RECOVERY_MARGIN_SECONDS
        )
        if self.DELIVERY_LEASE_SECONDS <= minimum_lease:
            raise ValueError(
                "DELIVERY_LEASE_SECONDS must exceed the Celery hard limit plus recovery margin"
            )
        return self

    model_config = SettingsConfigDict(
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()


settings = get_settings()
