from app.api.routes.auth import router as auth_router
from app.api.routes.endpoints import router as endpoints_router
from app.api.routes.events import router as events_router

__all__ = ["auth_router", "endpoints_router", "events_router"]
