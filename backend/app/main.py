from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI

from app.api import auth_router, endpoints_router, events_router
from app.core.config import settings
from app.database import check_db_connection

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Verify database availability on application startup."""
    connected, error = check_db_connection()
    if not connected:
        logger.warning("Application started without active database connection: %s", error)
    yield


app = FastAPI(
    title=settings.APP_NAME,
    description="Webhook Delivery and Reliability Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(auth_router)
app.include_router(endpoints_router)
app.include_router(events_router)


@app.get("/")
def root():
    return {
        "message": "Welcome to RelayOps",
        "status": "running",
        "version": "1.0.0",
    }


@app.get("/health")
def health_check():
    db_connected, _ = check_db_connection()
    return {
        "status": "healthy",
        "service": "RelayOps API",
        "database": "connected" if db_connected else "unavailable",
    }
