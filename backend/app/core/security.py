import base64
import binascii
from datetime import datetime, timedelta, timezone
import os
import secrets
from typing import Any

import bcrypt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jose import ExpiredSignatureError, JWTError, jwt

from app.core.config import settings


class TokenValidationError(Exception):
    """Raised when a JWT access token is expired or invalid."""

    def __init__(self, message: str, *, is_expired: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.is_expired = is_expired


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    password_bytes = password.encode("utf-8")
    hashed = bcrypt.hashpw(password_bytes, bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False


def create_access_token(
    subject: str,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a signed JWT access token for the given subject (user ID)."""
    now = datetime.now(timezone.utc)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload: dict[str, Any] = {
        "sub": subject,
        "iat": now,
        "exp": expire,
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token, raising TokenValidationError on failure."""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
    except ExpiredSignatureError as exc:
        raise TokenValidationError("Token has expired", is_expired=True) from exc
    except JWTError as exc:
        raise TokenValidationError("Could not validate credentials", is_expired=False) from exc

    if not payload.get("sub"):
        raise TokenValidationError("Token missing subject claim", is_expired=False)

    return payload


def generate_signing_secret() -> str:
    """Generate a cryptographically secure webhook signing secret."""
    return f"whsec_{secrets.token_urlsafe(32)}"


class SecretDecryptionError(Exception):
    """Raised when an encrypted endpoint signing secret cannot be decrypted."""


def _decode_aes_key(key_b64: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(key_b64.encode("ascii"))
    except (ValueError, binascii.Error) as exc:
        raise SecretDecryptionError("Invalid encryption key format") from exc
    if len(key) != 32:
        raise SecretDecryptionError("Invalid encryption key length")
    return key


def encrypt_signing_secret(
    raw_secret: str,
    *,
    associated_data: bytes,
    key_b64: str | None = None,
) -> tuple[str, str]:
    """Encrypt a webhook signing secret using AES-256-GCM authenticated encryption.

    Returns (base64url_ciphertext, base64url_nonce).
    """
    key = _decode_aes_key(key_b64 or settings.SIGNING_SECRET_ENCRYPTION_KEY)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, raw_secret.encode("utf-8"), associated_data)
    return (
        base64.urlsafe_b64encode(ciphertext).decode("ascii"),
        base64.urlsafe_b64encode(nonce).decode("ascii"),
    )


def decrypt_signing_secret(
    ciphertext_b64: str,
    nonce_b64: str,
    *,
    associated_data: bytes,
    key_b64: str | None = None,
) -> str:
    """Decrypt and authenticate an AES-256-GCM encrypted webhook signing secret."""
    key = _decode_aes_key(key_b64 or settings.SIGNING_SECRET_ENCRYPTION_KEY)
    try:
        nonce = base64.urlsafe_b64decode(nonce_b64.encode("ascii"))
        ciphertext = base64.urlsafe_b64decode(ciphertext_b64.encode("ascii"))
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, associated_data)
        return plaintext.decode("utf-8")
    except (InvalidTag, ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise SecretDecryptionError("Failed to decrypt endpoint signing secret") from exc
