from collections.abc import Generator
import logging

from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings

logger = logging.getLogger(__name__)

engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
    pool_size=settings.DB_POOL_SIZE,
    max_overflow=settings.DB_MAX_OVERFLOW,
    echo=settings.DB_ECHO,
)

SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
    class_=Session,
)


def get_db() -> Generator[Session, None, None]:
    """Provide a transactional database session per FastAPI request."""
    db = SessionLocal()
    try:
        yield db
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Database session error; transaction rolled back.")
        raise
    finally:
        db.close()


def check_db_connection() -> tuple[bool, str | None]:
    """Verify PostgreSQL connectivity using a lightweight SELECT 1 query."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True, None
    except OperationalError as exc:
        logger.error("PostgreSQL operational error during health check: %s", exc)
        return False, "Database connection failed"
    except SQLAlchemyError as exc:
        logger.error("SQLAlchemy error during health check: %s", exc)
        return False, "Database error"
