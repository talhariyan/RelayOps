import base64
import os

import pytest
from pydantic import ValidationError

from app.core.config import Settings


def _base_settings_kwargs(**overrides: object) -> dict[str, object]:
    key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    data: dict[str, object] = {
        "DATABASE_URL": "postgresql+psycopg://user:pass@localhost:5432/relayops",
        "JWT_SECRET_KEY": "x" * 32,
        "SIGNING_SECRET_ENCRYPTION_KEY": key,
    }
    data.update(overrides)
    return data


def test_http_delivery_defaults() -> None:
    """Verify safe production-aligned defaults for HTTP delivery settings."""
    cfg = Settings(**_base_settings_kwargs())
    assert cfg.DELIVERY_HTTP_DEADLINE_SECONDS == 20
    assert cfg.DELIVERY_HTTP_CONNECT_TIMEOUT_SECONDS == 5.0
    assert cfg.DELIVERY_HTTP_READ_TIMEOUT_SECONDS == 10.0
    assert cfg.DELIVERY_HTTP_WRITE_TIMEOUT_SECONDS == 5.0
    assert cfg.DELIVERY_HTTP_POOL_TIMEOUT_SECONDS == 2.0
    assert cfg.DELIVERY_MAX_RESPONSE_BYTES == 65536
    assert cfg.DELIVERY_MAX_RESPONSE_HEADERS == 64
    assert cfg.DELIVERY_MAX_RESPONSE_HEADER_BYTES == 16384
    assert cfg.DELIVERY_ALLOW_INSECURE_HTTP is False
    assert cfg.DELIVERY_ALLOW_CUSTOM_PORTS is False
    assert cfg.DELIVERY_ALLOWED_PORTS == [443]


def test_production_rejects_insecure_http_custom_ports_and_non_443_allowlist() -> None:
    """Production must forbid insecure HTTP, custom ports, and non-443 allowlists."""
    with pytest.raises(ValidationError, match="DELIVERY_ALLOW_INSECURE_HTTP"):
        Settings(
            **_base_settings_kwargs(
                ENVIRONMENT="production",
                DELIVERY_ALLOW_INSECURE_HTTP=True,
            )
        )

    with pytest.raises(ValidationError, match="DELIVERY_ALLOW_CUSTOM_PORTS"):
        Settings(
            **_base_settings_kwargs(
                ENVIRONMENT="production",
                DELIVERY_ALLOW_CUSTOM_PORTS=True,
            )
        )

    with pytest.raises(ValidationError, match="DELIVERY_ALLOW_CUSTOM_PORTS=True"):
        Settings(
            **_base_settings_kwargs(
                ENVIRONMENT="production",
                DELIVERY_ALLOWED_PORTS=[443, 8443],
            )
        )


def test_non_443_ports_require_custom_ports_enabled() -> None:
    """Non-443 ports are rejected when DELIVERY_ALLOW_CUSTOM_PORTS=False and accepted when True."""
    with pytest.raises(ValidationError, match="DELIVERY_ALLOW_CUSTOM_PORTS=True"):
        Settings(
            **_base_settings_kwargs(
                ENVIRONMENT="development",
                DELIVERY_ALLOW_CUSTOM_PORTS=False,
                DELIVERY_ALLOWED_PORTS=[8443],
            )
        )

    cfg = Settings(
        **_base_settings_kwargs(
            ENVIRONMENT="development",
            DELIVERY_ALLOW_INSECURE_HTTP=True,
            DELIVERY_ALLOW_CUSTOM_PORTS=True,
            DELIVERY_ALLOWED_PORTS="8443, 443, 443",
        )
    )
    assert cfg.DELIVERY_ALLOW_INSECURE_HTTP is True
    assert cfg.DELIVERY_ALLOW_CUSTOM_PORTS is True
    assert cfg.DELIVERY_ALLOWED_PORTS == [443, 8443]


@pytest.mark.parametrize(
    "bad_ports",
    [
        [True],
        [False],
        [443.0],
        ["443.0"],
        [-1],
        ["-1"],
        [0],
        ["0"],
        [65536],
        ["70000"],
        ["+443"],
        ["abc"],
        ["443,,8443"],
        "",
        [],
        "[true]",
        "[443.0]",
        "[invalid",
    ],
)
def test_allowed_ports_strict_validation_rejects_invalid_values(bad_ports: object) -> None:
    """Reject booleans, floats, out-of-range ints, and malformed port strings."""
    with pytest.raises(ValidationError):
        Settings(
            **_base_settings_kwargs(
                DELIVERY_ALLOW_CUSTOM_PORTS=True,
                DELIVERY_ALLOWED_PORTS=bad_ports,
            )
        )


def test_allowed_ports_env_var_loading(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify comma-separated and JSON-array DELIVERY_ALLOWED_PORTS from OS environment."""
    key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pass@localhost:5432/relayops")
    monkeypatch.setenv("JWT_SECRET_KEY", "x" * 32)
    monkeypatch.setenv("SIGNING_SECRET_ENCRYPTION_KEY", key)
    monkeypatch.setenv("DELIVERY_ALLOW_CUSTOM_PORTS", "true")
    monkeypatch.setenv("DELIVERY_ALLOWED_PORTS", "8443,443,8443")

    cfg_csv = Settings(_env_file=None)
    assert cfg_csv.DELIVERY_ALLOWED_PORTS == [443, 8443]

    monkeypatch.setenv("DELIVERY_ALLOWED_PORTS", "[9443, 443]")
    cfg_json = Settings(_env_file=None)
    assert cfg_json.DELIVERY_ALLOWED_PORTS == [443, 9443]


def test_http_phase_timeouts_cannot_exceed_deadline() -> None:
    """Connect/read/write/pool timeouts must not exceed the overall HTTP deadline."""
    with pytest.raises(ValidationError, match="DELIVERY_HTTP_READ_TIMEOUT_SECONDS"):
        Settings(
            **_base_settings_kwargs(
                DELIVERY_HTTP_DEADLINE_SECONDS=10,
                DELIVERY_HTTP_READ_TIMEOUT_SECONDS=11.0,
            )
        )

    with pytest.raises(ValidationError, match="DELIVERY_HTTP_CONNECT_TIMEOUT_SECONDS"):
        Settings(
            **_base_settings_kwargs(
                DELIVERY_HTTP_DEADLINE_SECONDS=5,
                DELIVERY_HTTP_CONNECT_TIMEOUT_SECONDS=6.0,
            )
        )
