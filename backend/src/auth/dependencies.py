"""FastAPI authentication and RBAC authorization dependencies."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.auth.service import AuthConfigError, InvalidTokenError, decode_access_token
from src.database import get_db
from src.models import Operator

SESSION_COOKIE_NAME = "sophos_session"


def extract_token_from_request(request: Request) -> str | None:
    """Extract JWT from Authorization Bearer header or HttpOnly session cookie."""
    auth_header = request.headers.get("Authorization")
    if auth_header:
        scheme, _, credentials = auth_header.partition(" ")
        if scheme.lower() == "bearer" and credentials.strip():
            return credentials.strip()

    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token and cookie_token.strip():
        return cookie_token.strip()

    return None


async def get_optional_operator(
    request: Request,
    db: AsyncSession,
) -> Operator | None:
    """Resolve active operator from request token if present and valid, else return None."""
    token = extract_token_from_request(request)
    if not token:
        return None

    try:
        payload = decode_access_token(token)
        operator_id = int(payload["sub"])
    except (AuthConfigError, InvalidTokenError, KeyError, TypeError, ValueError):
        return None

    operator = await db.scalar(select(Operator).where(Operator.id == operator_id))
    if operator is None or not operator.is_active:
        return None
    return operator


async def get_current_operator(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> Operator:
    """Require a valid JWT (Bearer header or HttpOnly cookie) and return the active Operator."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    token = extract_token_from_request(request)
    if not token:
        raise unauthorized

    try:
        payload = decode_access_token(token)
    except AuthConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication service is misconfigured.",
        ) from exc
    except InvalidTokenError as exc:
        raise unauthorized from exc

    try:
        operator_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError) as exc:
        raise unauthorized from exc

    operator = await db.scalar(select(Operator).where(Operator.id == operator_id))
    if operator is None or not operator.is_active:
        raise unauthorized

    return operator


def require_role(
    *roles: str,
) -> Callable[..., Coroutine[Any, Any, Operator]]:
    """Dependency factory enforcing that the authenticated operator holds an allowed role."""
    allowed_roles = frozenset(role.strip() for role in roles if role.strip())
    if not allowed_roles:
        raise ValueError("require_role() requires at least one non-empty role name.")

    async def _role_guard(
        current_operator: Operator = Depends(get_current_operator),
    ) -> Operator:
        if current_operator.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation.",
            )
        return current_operator

    return _role_guard
