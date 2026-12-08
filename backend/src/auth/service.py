"""Authentication service: bcrypt password hashing, PyJWT tokens, and operator management."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import Settings, get_settings
from src.models import Operator

ALLOWED_JWT_ALGORITHMS = frozenset({"HS256", "HS384", "HS512"})

_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class AuthError(Exception):
    """Base exception for authentication and token failures."""


class AuthConfigError(AuthError):
    """Raised when JWT configuration is missing or insecure."""


class InvalidTokenError(AuthError):
    """Raised when a JWT access token is malformed, invalid, or expired."""


class OperatorExistsError(AuthError):
    """Raised when creating an operator with a duplicate username."""


def hash_password(password: str) -> str:
    """Hash a plaintext password with bcrypt."""
    if not password:
        raise ValueError("Password must not be empty.")
    if len(password.encode("utf-8")) > 72:
        raise ValueError("Password must not exceed 72 UTF-8 bytes.")
    return _pwd_context.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    if not plain_password or not password_hash:
        return False
    if len(plain_password.encode("utf-8")) > 72:
        return False
    try:
        return _pwd_context.verify(plain_password, password_hash)
    except ValueError:
        return False


def _validated_jwt_config(settings: Settings) -> tuple[str, str]:
    secret = (settings.JWT_SECRET_KEY or "").strip()
    if not secret:
        raise AuthConfigError("JWT_SECRET_KEY is not configured.")

    algorithm = (settings.JWT_ALGORITHM or "HS256").strip().upper()
    if algorithm not in ALLOWED_JWT_ALGORITHMS:
        raise AuthConfigError(f"Unsupported JWT_ALGORITHM: {algorithm}")

    return secret, algorithm


def create_access_token(
    operator: Operator,
    settings: Settings | None = None,
) -> str:
    """Issue a signed JWT access token containing minimal non-sensitive operator claims."""
    cfg = settings or get_settings()
    secret, algorithm = _validated_jwt_config(cfg)

    now = datetime.now(timezone.utc)
    expire_minutes = max(1, cfg.JWT_EXPIRE_MINUTES)
    payload: dict[str, Any] = {
        "sub": str(operator.id),
        "username": operator.username,
        "role": operator.role,
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=expire_minutes),
    }
    return jwt.encode(payload, secret, algorithm=algorithm)


def decode_access_token(
    token: str,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Decode and validate a JWT access token, returning its verified claims."""
    cfg = settings or get_settings()
    secret, algorithm = _validated_jwt_config(cfg)

    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=[algorithm],
            options={"require": ["sub", "exp", "iat"]},
        )
    except jwt.PyJWTError as exc:
        raise InvalidTokenError("Invalid or expired authentication token.") from exc

    if payload.get("type") != "access":
        raise InvalidTokenError("Invalid token type.")

    return payload


async def authenticate_operator(
    db: AsyncSession,
    username: str,
    password: str,
) -> Operator | None:
    """Authenticate an operator by username and password, returning None on failure or inactive."""
    stmt = select(Operator).where(Operator.username == username)
    operator = await db.scalar(stmt)
    if operator is None:
        _pwd_context.dummy_verify()
        return None

    if not verify_password(password, operator.password_hash):
        return None

    if not operator.is_active:
        return None

    return operator


async def create_operator(
    db: AsyncSession,
    *,
    username: str,
    password: str,
    role: str = "operator",
    is_active: bool = True,
) -> Operator:
    """Create a new operator with a bcrypt-hashed password."""
    existing = await db.scalar(select(Operator.id).where(Operator.username == username))
    if existing is not None:
        raise OperatorExistsError(f"Operator '{username}' already exists.")

    operator = Operator(
        username=username,
        password_hash=hash_password(password),
        role=role,
        is_active=is_active,
    )
    db.add(operator)
    await db.flush()
    await db.refresh(operator)
    return operator


async def ensure_initial_operator(
    db: AsyncSession,
    settings: Settings | None = None,
) -> Operator | None:
    """Create the initial admin operator from settings when the operators table is empty."""
    cfg = settings or get_settings()
    admin_password = (cfg.ADMIN_PASSWORD or "").strip()
    if not admin_password:
        return None

    existing_id = await db.scalar(select(Operator.id).limit(1))
    if existing_id is not None:
        return None

    admin_username = (cfg.ADMIN_USERNAME or "admin").strip() or "admin"
    operator = Operator(
        username=admin_username,
        password_hash=hash_password(cfg.ADMIN_PASSWORD),
        role="admin",
        is_active=True,
    )
    db.add(operator)
    await db.commit()
    await db.refresh(operator)
    return operator
