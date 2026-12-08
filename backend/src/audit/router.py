"""FastAPI routes for querying immutable audit logs."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.audit.schemas import AuditLogOut
from src.auth.dependencies import get_current_operator
from src.database import get_db
from src.models import AuditLog, Operator

router = APIRouter(prefix="/api/audit-logs", tags=["audit"])


@router.get("", response_model=list[AuditLogOut])
async def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    firewall_id: int | None = Query(default=None),
    action: str | None = Query(default=None),
    _operator: Operator = Depends(get_current_operator),
    db: AsyncSession = Depends(get_db),
) -> list[AuditLogOut]:
    """Return masked operator/system audit trail filtered by action or firewall."""
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
    if action:
        stmt = stmt.where(AuditLog.action == action.strip())

    # If filtering by firewall_id, check target_type/target_id OR details_json.firewall_id
    # across recent records so both MySQL and in-memory test sessions behave identically.
    if firewall_id is None:
        rows = list((await db.scalars(stmt.limit(limit).offset(offset))).all())
        return [AuditLogOut.from_orm_model(entry) for entry in rows]

    all_rows = list((await db.scalars(stmt)).all())
    mapped = [AuditLogOut.from_orm_model(entry) for entry in all_rows]
    filtered = [entry for entry in mapped if entry.firewall_id == firewall_id]
    return filtered[offset : offset + limit]
