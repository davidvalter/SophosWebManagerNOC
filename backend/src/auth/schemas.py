"""Pydantic schemas for operator authentication and RBAC user management."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class LoginRequest(BaseModel):
    """Credentials payload for operator login."""

    username: str = Field(..., min_length=1, max_length=100)
    password: str = Field(..., min_length=1, max_length=256)

    @field_validator("username")
    @classmethod
    def strip_username(cls, value: str) -> str:
        """Trim surrounding whitespace from username."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Username must not be blank.")
        return cleaned


class OperatorOut(BaseModel):
    """Public operator representation (never includes password hashes)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    """Access token and operator profile returned on successful login."""

    access_token: str
    token_type: str = "bearer"
    operator: OperatorOut


class CreateOperatorRequest(BaseModel):
    """Admin-only payload to provision an additional operator account."""

    username: str = Field(..., min_length=3, max_length=100, pattern=r"^[a-zA-Z0-9._-]+$")
    password: str = Field(..., min_length=12, max_length=128)
    role: Literal["admin", "operator", "viewer"] = "operator"
    is_active: bool = True

    @field_validator("password")
    @classmethod
    def validate_password_byte_length(cls, value: str) -> str:
        """Ensure password fits within bcrypt's 72-byte input limit."""
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must not exceed 72 UTF-8 bytes.")
        return value
