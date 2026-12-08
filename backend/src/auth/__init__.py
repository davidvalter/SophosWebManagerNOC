"""Operator authentication, JWT/cookie session handling, and RBAC dependencies."""

from src.auth.dependencies import (
    SESSION_COOKIE_NAME,
    get_current_operator,
    get_optional_operator,
    require_role,
)
from src.auth.router import router
from src.auth.schemas import (
    CreateOperatorRequest,
    LoginRequest,
    OperatorOut,
    TokenResponse,
)
from src.auth.service import (
    AuthConfigError,
    AuthError,
    InvalidTokenError,
    OperatorExistsError,
    authenticate_operator,
    create_access_token,
    create_operator,
    decode_access_token,
    ensure_initial_operator,
    hash_password,
    verify_password,
)

__all__ = [
    "AuthConfigError",
    "AuthError",
    "CreateOperatorRequest",
    "InvalidTokenError",
    "LoginRequest",
    "OperatorExistsError",
    "OperatorOut",
    "SESSION_COOKIE_NAME",
    "TokenResponse",
    "authenticate_operator",
    "create_access_token",
    "create_operator",
    "decode_access_token",
    "ensure_initial_operator",
    "get_current_operator",
    "get_optional_operator",
    "hash_password",
    "require_role",
    "router",
    "verify_password",
]
