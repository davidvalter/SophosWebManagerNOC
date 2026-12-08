"""Pydantic schemas for batch jobs, dry-run diffs, SSE updates, and snapshot rollback."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from src.models import Job, JobItem, JobItemStatus, JobStatus


def serialize_job_status(status: str | JobStatus, *, dry_run: bool = False) -> str:
    """Map internal DB `JobStatus` to frontend `JobStatus` contract."""
    raw = status.value if isinstance(status, JobStatus) else str(status)
    upper = raw.upper()
    if upper == JobStatus.COMPLETED.value and dry_run:
        return "dry_run_completed"
    return raw.lower()


def serialize_job_item_status(status: str | JobItemStatus, *, dry_run: bool = False) -> str:
    """Map internal DB `JobItemStatus` to frontend `JobItemStatus` contract."""
    raw = status.value if isinstance(status, JobItemStatus) else str(status)
    upper = raw.upper()
    if upper == JobItemStatus.DRY_RUN_OK.value:
        return "dry_run"
    if upper == JobItemStatus.NO_CHANGES.value:
        return "dry_run" if dry_run else "success"
    return raw.lower()


class CreateJobRequest(BaseModel):
    """Payload to schedule a dry-run or live batch operation across firewalls."""

    module: str = Field(..., min_length=1, max_length=64)
    operation: str = Field(..., min_length=1, max_length=64)
    firewall_ids: list[int] = Field(..., min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    dry_run: bool = True

    @field_validator("module", "operation")
    @classmethod
    def normalize_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Campo obrigatorio nao pode ficar em branco.")
        return cleaned

    @field_validator("firewall_ids")
    @classmethod
    def deduplicate_firewall_ids(cls, value: list[int]) -> list[int]:
        deduped: list[int] = []
        for item in value:
            if item <= 0:
                raise ValueError("IDs de firewall devem ser positivos.")
            if item not in deduped:
                deduped.append(item)
        if not deduped:
            raise ValueError("Selecione ao menos um firewall.")
        return deduped


class CreateJobResponse(BaseModel):
    """Response returned immediately when a job is queued."""

    job_id: int
    status: str


class JobItemOut(BaseModel):
    """Per-firewall execution state aligned with `frontend/src/types/api.ts`."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    firewall_id: int
    firewall_name: str
    status: str
    api_version_used: str | None = None
    diff_summary: dict[str, Any] | str | None = None
    response_code: str | int | None = None
    message: str | None = None
    snapshot_id: int | None = None
    can_rollback: bool
    updated_at: datetime | None = None

    @classmethod
    def from_orm_model(cls, item: JobItem, *, dry_run: bool = False) -> JobItemOut:
        """Serialize an ORM JobItem to the frontend schema."""
        mapped_status = serialize_job_item_status(item.status, dry_run=dry_run)
        can_rollback = (
            item.snapshot_id is not None
            and not dry_run
            and mapped_status == "success"
        )
        return cls(
            id=item.id,
            firewall_id=item.firewall_id,
            firewall_name=item.firewall_name,
            status=mapped_status,
            api_version_used=item.api_version_used,
            diff_summary=item.diff_summary,
            response_code=item.response_code,
            message=item.message,
            snapshot_id=item.snapshot_id,
            can_rollback=can_rollback,
            updated_at=item.finished_at or item.created_at,
        )


class JobOut(BaseModel):
    """Batch job representation aligned with `frontend/src/types/api.ts`."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    module: str
    operation: str
    dry_run: bool
    status: str
    created_at: datetime
    completed_at: datetime | None = None
    operator_username: str | None = None
    total_items: int
    success_count: int
    failed_count: int
    items: list[JobItemOut] | None = None

    @classmethod
    def from_orm_model(cls, job: Job, *, include_items: bool = True) -> JobOut:
        """Serialize an ORM Job and optionally its items."""
        operator_obj = getattr(job, "operator", None)
        operator_username = operator_obj.username if operator_obj is not None else None
        raw_items = getattr(job, "items", None)
        serialized_items: list[JobItemOut] | None = None
        if include_items and raw_items is not None:
            serialized_items = [
                JobItemOut.from_orm_model(item, dry_run=job.dry_run)
                for item in sorted(raw_items, key=lambda entry: entry.id)
            ]

        return cls(
            id=job.id,
            module=job.module,
            operation=job.operation,
            dry_run=job.dry_run,
            status=serialize_job_status(job.status, dry_run=job.dry_run),
            created_at=job.created_at,
            completed_at=job.finished_at,
            operator_username=operator_username,
            total_items=job.total_hosts,
            success_count=job.completed_hosts,
            failed_count=job.failed_hosts,
            items=serialized_items,
        )


class RollbackResponse(BaseModel):
    """Outcome of restoring an EntitySnapshot onto its target firewall."""

    snapshot_id: int
    status: str
    response_code: str | int | None = None
    message: str
