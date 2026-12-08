"""FastAPI routes for batch jobs, live SSE progress streams, and snapshot rollbacks."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from sse_starlette.sse import EventSourceResponse

from src.auth.dependencies import get_current_operator, require_role
from src.database import get_db
from src.jobs.broadcaster import job_broadcaster
from src.jobs.handlers import PayloadCompatibilityError, UnsupportedOperationError
from src.jobs.runner import (
    JobRunner,
    JobValidationError,
    RollbackExecutionError,
    SnapshotNotFoundError,
    get_job_runner,
)
from src.jobs.schemas import (
    CreateJobRequest,
    CreateJobResponse,
    JobItemOut,
    JobOut,
    RollbackResponse,
    serialize_job_status,
)
from src.models import Job, JobItem, JobStatus, Operator
from src.security.crypto import VaultError

router = APIRouter(prefix="/api/jobs", tags=["jobs"])
snapshots_router = APIRouter(prefix="/api/snapshots", tags=["snapshots"])

_TERMINAL_JOB_STATUSES = frozenset(
    {
        JobStatus.COMPLETED.value,
        JobStatus.PARTIAL_SUCCESS.value,
        JobStatus.FAILED.value,
    }
)


@router.post("", response_model=CreateJobResponse, status_code=status.HTTP_201_CREATED)
async def create_batch_job(
    payload: CreateJobRequest,
    operator: Operator = Depends(require_role("admin", "operator")),
    db: AsyncSession = Depends(get_db),
    runner: JobRunner = Depends(get_job_runner),
) -> CreateJobResponse:
    """Create and dispatch an asynchronous batch job (dry-run or live application)."""
    try:
        job = await runner.create_job(db, operator=operator, payload=payload)
    except JobValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except (PayloadCompatibilityError, UnsupportedOperationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    return CreateJobResponse(
        job_id=job.id,
        status=serialize_job_status(job.status, dry_run=job.dry_run),
    )


@router.get("", response_model=list[JobOut])
async def list_jobs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    module: str | None = Query(default=None),
    _operator: Operator = Depends(get_current_operator),
    db: AsyncSession = Depends(get_db),
) -> list[JobOut]:
    """List recent batch jobs ordered newest-first."""
    stmt = (
        select(Job)
        .options(selectinload(Job.operator), selectinload(Job.items))
        .order_by(Job.created_at.desc(), Job.id.desc())
        .limit(limit)
        .offset(offset)
    )
    if module:
        stmt = stmt.where(Job.module == module.strip())

    jobs = list((await db.scalars(stmt)).all())
    return [JobOut.from_orm_model(job, include_items=True) for job in jobs]


@router.get("/{job_id}", response_model=JobOut)
async def get_job_details(
    job_id: int,
    _operator: Operator = Depends(get_current_operator),
    db: AsyncSession = Depends(get_db),
) -> JobOut:
    """Return full status and per-firewall items for a batch job."""
    stmt = (
        select(Job)
        .options(selectinload(Job.operator), selectinload(Job.items))
        .where(Job.id == job_id)
    )
    job = await db.scalar(stmt)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Job {job_id} nao encontrado.",
        )
    return JobOut.from_orm_model(job, include_items=True)


@router.get("/{job_id}/stream")
async def stream_job_progress(
    job_id: int,
    _operator: Operator = Depends(get_current_operator),
    db: AsyncSession = Depends(get_db),
) -> EventSourceResponse:
    """Stream real-time `item_update`, `job_update`, and `done` SSE events for a job."""
    job = await db.scalar(
        select(Job)
        .options(selectinload(Job.items))
        .where(Job.id == job_id)
    )
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Job {job_id} nao encontrado.",
        )

    initial_status = serialize_job_status(job.status, dry_run=job.dry_run)
    initial_items = [
        JobItemOut.from_orm_model(item, dry_run=job.dry_run).model_dump(mode="json")
        for item in job.items
    ]
    is_finished = job.status in _TERMINAL_JOB_STATUSES

    async def event_generator() -> AsyncIterator[dict[str, str]]:
        queue = job_broadcaster.subscribe(job_id) if not is_finished else None
        try:
            yield {
                "event": "job_update",
                "data": json.dumps(
                    {
                        "event": "job_update",
                        "job_id": job_id,
                        "status": initial_status,
                    }
                ),
            }
            for item_payload in initial_items:
                yield {
                    "event": "item_update",
                    "data": json.dumps(
                        {
                            "event": "item_update",
                            "job_id": job_id,
                            "status": initial_status,
                            "item": item_payload,
                        }
                    ),
                }

            if is_finished:
                yield {
                    "event": "done",
                    "data": json.dumps(
                        {
                            "event": "done",
                            "job_id": job_id,
                            "status": initial_status,
                            "message": "Job finalizado.",
                        }
                    ),
                }
                return

            assert queue is not None
            while True:
                try:
                    event_data: dict[str, Any] = await asyncio.wait_for(
                        queue.get(),
                        timeout=15.0,
                    )
                except TimeoutError:
                    yield {"comment": "keepalive"}
                    continue

                event_name = str(event_data.get("event") or "item_update")
                yield {
                    "event": event_name,
                    "data": json.dumps(event_data),
                }
                if event_name == "done":
                    return
        finally:
            if queue is not None:
                job_broadcaster.unsubscribe(job_id, queue)

    return EventSourceResponse(event_generator())


@router.post("/{job_id}/items/{item_id}/rollback", response_model=RollbackResponse)
async def rollback_job_item(
    job_id: int,
    item_id: int,
    operator: Operator = Depends(require_role("admin", "operator")),
    db: AsyncSession = Depends(get_db),
    runner: JobRunner = Depends(get_job_runner),
) -> RollbackResponse:
    """Restore the pre-change XML snapshot associated with a specific `JobItem`."""
    item = await db.scalar(
        select(JobItem).where(JobItem.id == item_id, JobItem.job_id == job_id)
    )
    if item is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"JobItem {item_id} nao encontrado no job {job_id}.",
        )
    if item.snapshot_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Este item nao possui snapshot restauravel.",
        )

    return await _execute_rollback(
        db=db,
        runner=runner,
        snapshot_id=item.snapshot_id,
        operator=operator,
    )


@snapshots_router.post("/{snapshot_id}/rollback", response_model=RollbackResponse)
async def rollback_by_snapshot_id(
    snapshot_id: int,
    operator: Operator = Depends(require_role("admin", "operator")),
    db: AsyncSession = Depends(get_db),
    runner: JobRunner = Depends(get_job_runner),
) -> RollbackResponse:
    """Restore an `EntitySnapshot` onto its target firewall."""
    return await _execute_rollback(
        db=db,
        runner=runner,
        snapshot_id=snapshot_id,
        operator=operator,
    )


async def _execute_rollback(
    *,
    db: AsyncSession,
    runner: JobRunner,
    snapshot_id: int,
    operator: Operator,
) -> RollbackResponse:
    try:
        return await runner.rollback_snapshot(
            db,
            snapshot_id=snapshot_id,
            operator=operator,
        )
    except SnapshotNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except RollbackExecutionError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except VaultError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Credential vault error during rollback.",
        ) from exc
