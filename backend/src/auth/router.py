"""Authentication and operator management API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.auth.dependencies import (
    SESSION_COOKIE_NAME,
    get_current_operator,
    get_optional_operator,
    require_role,
)
from src.auth.schemas import (
    CreateOperatorRequest,
    LoginRequest,
    OperatorOut,
    TokenResponse,
)
from src.auth.service import (
    AuthConfigError,
    OperatorExistsError,
    authenticate_operator,
    create_access_token,
    create_operator,
)
from src.config import get_settings
from src.database import get_db
from src.models import Operator
from src.security.masking import record_audit_log

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _is_https_request(request: Request) -> bool:
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    first_proto = forwarded_proto.split(",")[0].strip().lower()
    return request.url.scheme == "https" or first_proto == "https"


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Authenticate an operator, set an HttpOnly session cookie, and return a JWT."""
    operator = await authenticate_operator(db, payload.username, payload.password)
    client_ip = _client_ip(request)

    if operator is None:
        await record_audit_log(
            db,
            operator=payload.username,
            action="auth.login_failed",
            target_type="operator",
            target_id=payload.username,
            details={"reason": "invalid_credentials", "ip": client_ip},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    settings = get_settings()
    try:
        access_token = create_access_token(operator, settings=settings)
    except AuthConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication service is misconfigured.",
        ) from exc

    await record_audit_log(
        db,
        operator=operator,
        action="auth.login",
        target_type="operator",
        target_id=operator.id,
        details={"ip": client_ip},
    )
    await db.commit()

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=access_token,
        max_age=max(1, settings.JWT_EXPIRE_MINUTES) * 60,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
    )

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        operator=OperatorOut.model_validate(operator),
    )


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Clear the HttpOnly session cookie and audit the logout if authenticated."""
    operator = await get_optional_operator(request, db)
    if operator is not None:
        await record_audit_log(
            db,
            operator=operator,
            action="auth.logout",
            target_type="operator",
            target_id=operator.id,
            details={"ip": _client_ip(request)},
        )
        await db.commit()

    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
    )
    return {"message": "Logged out"}


@router.get("/me", response_model=OperatorOut)
async def read_current_operator(
    current_operator: Operator = Depends(get_current_operator),
) -> OperatorOut:
    """Return the currently authenticated operator profile."""
    return OperatorOut.model_validate(current_operator)


@router.post(
    "/operators",
    response_model=OperatorOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_operator_account(
    payload: CreateOperatorRequest,
    request: Request,
    admin_operator: Operator = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
) -> OperatorOut:
    """Provision an additional operator account (admin role required)."""
    try:
        new_operator = await create_operator(
            db,
            username=payload.username,
            password=payload.password,
            role=payload.role,
            is_active=payload.is_active,
        )
    except OperatorExistsError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    await record_audit_log(
        db,
        operator=admin_operator,
        action="operator.create",
        target_type="operator",
        target_id=new_operator.id,
        details={
            "username": new_operator.username,
            "role": new_operator.role,
            "is_active": new_operator.is_active,
            "ip": _client_ip(request),
        },
    )
    await db.commit()
    return OperatorOut.model_validate(new_operator)
