import base64
import binascii
from functools import lru_cache
import json
from pathlib import Path
from typing import Annotated

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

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
    DELIVERY_HTTP_CONNECT_TIMEOUT_SECONDS: float = Field(default=5.0, gt=0)
    DELIVERY_HTTP_READ_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0)
    DELIVERY_HTTP_WRITE_TIMEOUT_SECONDS: float = Field(default=5.0, gt=0)
    DELIVERY_HTTP_POOL_TIMEOUT_SECONDS: float = Field(default=2.0, gt=0)
    DELIVERY_MAX_RESPONSE_BYTES: int = Field(default=65536, ge=1024)
    DELIVERY_MAX_RESPONSE_HEADERS: int = Field(default=64, ge=1)
    DELIVERY_MAX_RESPONSE_HEADER_BYTES: int = Field(default=16384, ge=1024)
    DELIVERY_ALLOW_INSECURE_HTTP: bool = False
    DELIVERY_ALLOW_CUSTOM_PORTS: bool = False
    DELIVERY_ALLOWED_PORTS: Annotated[list[int], NoDecode] = Field(default_factory=lambda: [443])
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

    @field_validator("DELIVERY_ALLOWED_PORTS", mode="before")
    @classmethod
    def parse_allowed_ports(cls, value: object) -> list[int]:
        def _parse_port(item: object) -> int:
            if isinstance(item, bool):
                raise ValueError("DELIVERY_ALLOWED_PORTS entries cannot be booleans")
            if isinstance(item, int):
                port = item
            elif isinstance(item, str):
                token = item.strip()
                if not token or not token.isascii() or not token.isdigit():
                    raise ValueError(
                        "DELIVERY_ALLOWED_PORTS string entries must be digits only"
                    )
                port = int(token)
            else:
                raise ValueError(
                    "DELIVERY_ALLOWED_PORTS entries must be integers or digit-only strings"
                )
            if not (1 <= port <= 65535):
                raise ValueError("DELIVERY_ALLOWED_PORTS entries must be between 1 and 65535")
            return port

        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                raise ValueError("DELIVERY_ALLOWED_PORTS must contain at least one port")
            if raw.startswith("[") and raw.endswith("]"):
                try:
                    parsed = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise ValueError("DELIVERY_ALLOWED_PORTS JSON value is invalid") from exc
                if not isinstance(parsed, list):
                    raise ValueError("DELIVERY_ALLOWED_PORTS JSON value must be a list")
                items: list[object] = parsed
            else:
                parts = raw.split(",")
                if any(not part.strip() for part in parts):
                    raise ValueError("DELIVERY_ALLOWED_PORTS contains an empty port entry")
                items = [part.strip() for part in parts]
        elif isinstance(value, (list, tuple, set)):
            items = list(value)
        else:
            raise ValueError("DELIVERY_ALLOWED_PORTS must be a list or comma-separated string")

        if not items:
            raise ValueError("DELIVERY_ALLOWED_PORTS must contain at least one port")
        return sorted({_parse_port(item) for item in items})

    @model_validator(mode="after")
    def validate_delivery_time_limits(self) -> "Settings":
        """Keep future HTTP execution within its worker lease with recovery slack."""
        if self.ENVIRONMENT.strip().lower() == "production":
            if self.DELIVERY_ALLOW_INSECURE_HTTP:
                raise ValueError("DELIVERY_ALLOW_INSECURE_HTTP cannot be enabled in production")
            if self.DELIVERY_ALLOW_CUSTOM_PORTS:
                raise ValueError("DELIVERY_ALLOW_CUSTOM_PORTS cannot be enabled in production")

        if not self.DELIVERY_ALLOW_CUSTOM_PORTS and self.DELIVERY_ALLOWED_PORTS != [443]:
            raise ValueError(
                "Non-443 ports in DELIVERY_ALLOWED_PORTS require DELIVERY_ALLOW_CUSTOM_PORTS=True"
            )

        for timeout_name in (
            "DELIVERY_HTTP_CONNECT_TIMEOUT_SECONDS",
            "DELIVERY_HTTP_READ_TIMEOUT_SECONDS",
            "DELIVERY_HTTP_WRITE_TIMEOUT_SECONDS",
            "DELIVERY_HTTP_POOL_TIMEOUT_SECONDS",
        ):
            if getattr(self, timeout_name) > self.DELIVERY_HTTP_DEADLINE_SECONDS:
                raise ValueError(f"{timeout_name} must not exceed DELIVERY_HTTP_DEADLINE_SECONDS")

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
