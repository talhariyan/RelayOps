"""Service exports loaded lazily to keep standalone services decoupled."""

from importlib import import_module
from typing import Any

_SERVICE_MODULES = {
    "EmailAlreadyRegisteredError": "auth_service",
    "authenticate_user": "auth_service",
    "get_user_by_email": "auth_service",
    "register_user": "auth_service",
    "EndpointNotFoundError": "endpoint_service",
    "create_endpoint": "endpoint_service",
    "delete_endpoint": "endpoint_service",
    "get_decrypted_signing_secret": "endpoint_service",
    "get_endpoint": "endpoint_service",
    "list_endpoints": "endpoint_service",
    "rotate_endpoint_secret": "endpoint_service",
    "update_endpoint": "endpoint_service",
    "DeliveryClaim": "delivery_service",
    "DeliveryResult": "delivery_service",
    "claim_delivery": "delivery_service",
    "complete_delivery": "delivery_service",
    "recover_expired_deliveries": "delivery_service",
}

__all__ = list(_SERVICE_MODULES)


def __getattr__(name: str) -> Any:
    module_name = _SERVICE_MODULES.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = import_module(f".{module_name}", __name__)
    value = getattr(module, name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
