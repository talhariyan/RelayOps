from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import hash_password, verify_password
from app.models import User
from app.schemas.auth import UserRegisterRequest


class EmailAlreadyRegisteredError(Exception):
    """Raised when attempting to register an email that already exists."""


def get_user_by_email(db: Session, email: str) -> User | None:
    """Fetch a user by normalized lowercase email."""
    normalized_email = email.strip().lower()
    return db.execute(
        select(User).where(User.email == normalized_email)
    ).scalar_one_or_none()


def register_user(db: Session, payload: UserRegisterRequest) -> User:
    """Create and persist a new user with a securely hashed password."""
    if get_user_by_email(db, payload.email) is not None:
        raise EmailAlreadyRegisteredError("Email is already registered")

    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise EmailAlreadyRegisteredError("Email is already registered") from exc

    db.refresh(user)
    return user


def authenticate_user(db: Session, email: str, password: str) -> User | None:
    """Validate user credentials and return the User if valid, else None."""
    user = get_user_by_email(db, email)
    if user is None:
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user
