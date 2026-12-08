"""Pydantic schema mapping ORM `AuditLog` to `frontend/src/types/api.ts`."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from src.models import AuditLog


class AuditLogOut(BaseModel):
    """Public audit log entry aligned with `frontend/src/types/api.ts`."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    operator_id: int | None = None
    operator_username: str | None = None
    action: str
    resource_type: str
    resource_id: str | int | None = None
    firewall_id: int | None = None
    firewall_name: str | None = None
    details: dict[str, Any] | str | None = None
    status: str | None = None
    ip_address: str | None = None
    created_at: datetime

    @classmethod
    def from_orm_model(cls, log: AuditLog) -> AuditLogOut:
        """Convert an ORM `AuditLog` into the frontend contract format."""
        details = log.details_json if isinstance(log.details_json, dict) else {}
        firewall_id: int | None = None
        if log.target_type == "firewall" and log.target_id and log.target_id.isdigit():
            firewall_id = int(log.target_id)
        elif isinstance(details.get("firewall_id"), int):
            firewall_id = details["firewall_id"]

        firewall_name = details.get("firewall_name") or (
            details.get("name") if log.target_type == "firewall" else None
        )
        status_val = details.get("status")
        if status_val is None and "success" in details:
            status_val = "success" if details["success"] else "failed"

        return cls(
            id=log.id,
            operator_id=log.operator_id,
            operator_username=log.operator_username,
            action=log.action,
            resource_type=log.target_type,
            resource_id=log.target_id,
            firewall_id=firewall_id,
            firewall_name=str(firewall_name) if firewall_name is not None else None,
            details=log.details_json,
            status=str(status_val) if status_val is not None else None,
            ip_address=str(details["ip"]) if details.get("ip") is not None else None,
            created_at=log.created_at,
        )
