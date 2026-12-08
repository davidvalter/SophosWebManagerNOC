"""Async batch job runner with per-host concurrency semaphore, snapshots, SSE, and rollback."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from src.config import get_settings
from src.database import AsyncSessionLocal
from src.jobs.broadcaster import JobEventBroadcaster, job_broadcaster
from src.jobs.handlers import (
    HostOperationError,
    ModuleOperationRegistry,
    PayloadCompatibilityError,
    UnsupportedOperationError,
    module_handler_registry,
)
from src.jobs.schemas import (
    CreateJobRequest,
    JobItemOut,
    RollbackResponse,
    serialize_job_status,
)
from src.models import (
    ConnectivityStatus,
    EntitySnapshot,
    Firewall,
    Job,
    JobItem,
    JobItemStatus,
    JobStatus,
    Operator,
)
from src.security.crypto import CryptoService, VaultError, get_crypto_service
from src.security.masking import mask_log_message, record_audit_log
from src.sophos.adapters import DEFAULT_FALLBACK_API_VERSION
from src.sophos.client import SophosResponse, SophosXMLClient
from src.sophos.xml_utils import XMLParseError, compute_xml_diff, parse_xml, serialize_xml

logger = logging.getLogger("sophos_manager.jobs")


class JobError(Exception):
    """Base error for batch job and snapshot operations."""


class JobNotFoundError(JobError):
    """Raised when a job ID is not found."""


class SnapshotNotFoundError(JobError):
    """Raised when a snapshot ID or job item snapshot is not found."""


class JobValidationError(JobError):
    """Raised when one or more target firewalls do not exist."""


class RollbackExecutionError(JobError):
    """Raised when snapshot rollback cannot execute due to missing creds or connectivity."""


@dataclass(frozen=True, slots=True)
class _WorkUnit:
    item_id: int
    firewall_id: int
    firewall_name: str
    candidate_ips: list[str]
    api_port: int
    preferred_ip: str | None
    known_api_version: str | None
    sfos_version: str | None
    username: str | None
    password: str | None


@dataclass(frozen=True, slots=True)
class _ItemOutcome:
    item_id: int
    firewall_id: int
    status: JobItemStatus
    api_version_used: str | None
    response_code: str | None
    message: str | None
    diff_summary: dict[str, Any] | None
    connectivity_status: ConnectivityStatus | None
    active_ip: str | None = None
    entity_name: str | None = None
    before_xml: str | None = None
    after_xml: str | None = None
    create_snapshot: bool = False


def _default_client_factory() -> SophosXMLClient:
    return SophosXMLClient(timeout=get_settings().SOPHOS_REQUEST_TIMEOUT)


class JobRunner:
    """Coordinates isolated per-host job execution, snapshot capture, SSE, and rollback."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession] = AsyncSessionLocal,
        client_factory: Callable[[], SophosXMLClient] = _default_client_factory,
        crypto_factory: Callable[[], CryptoService] = get_crypto_service,
        handler_registry: ModuleOperationRegistry = module_handler_registry,
        broadcaster: JobEventBroadcaster = job_broadcaster,
        max_concurrency: int | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._client_factory = client_factory
        self._crypto_factory = crypto_factory
        self._handler_registry = handler_registry
        self._broadcaster = broadcaster
        self._max_concurrency = max_concurrency
        self._active_tasks: set[asyncio.Task[None]] = set()

    def _effective_concurrency(self) -> int:
        if self._max_concurrency is not None:
            return max(1, self._max_concurrency)
        return max(1, get_settings().MAX_CONCURRENT_FIREWALLS)

    async def create_job(
        self,
        db: AsyncSession,
        *,
        operator: Operator,
        payload: CreateJobRequest,
        dispatch: bool = True,
    ) -> Job:
        """Persist a new `Job` and its `JobItem` rows, optionally spawning background execution."""
        stmt = (
            select(Firewall)
            .options(selectinload(Firewall.credential))
            .where(Firewall.id.in_(payload.firewall_ids))
        )
        firewalls = list((await db.scalars(stmt)).all())
        fw_by_id = {fw.id: fw for fw in firewalls}
        missing_ids = [fw_id for fw_id in payload.firewall_ids if fw_id not in fw_by_id]
        if missing_ids:
            raise JobValidationError(
                f"Firewalls nao encontrados no inventario: {missing_ids}"
            )

        handler = self._handler_registry.resolve(payload.module, payload.operation)
        for fw_id in payload.firewall_ids:
            fw = fw_by_id[fw_id]
            handler.validate_for_firewall(
                module=payload.module,
                operation=payload.operation,
                payload=payload.payload,
                api_version=fw.api_version,
                sfos_version=fw.sfos_version,
                firewall_name=fw.name,
            )

        job = Job(
            operator_id=operator.id,
            module=payload.module,
            operation=payload.operation,
            dry_run=payload.dry_run,
            status=JobStatus.PENDING.value,
            payload_json=payload.payload,
            total_hosts=len(payload.firewall_ids),
            completed_hosts=0,
            failed_hosts=0,
        )
        db.add(job)
        await db.flush()

        for fw_id in payload.firewall_ids:
            fw = fw_by_id[fw_id]
            db.add(
                JobItem(
                    job_id=job.id,
                    firewall_id=fw.id,
                    firewall_name=fw.name,
                    status=JobItemStatus.PENDING.value,
                )
            )

        await record_audit_log(
            db,
            operator=operator,
            action="job.create",
            target_type="job",
            target_id=job.id,
            details={
                "module": job.module,
                "operation": job.operation,
                "dry_run": job.dry_run,
                "firewall_ids": payload.firewall_ids,
            },
        )
        await db.commit()
        await db.refresh(job)

        if dispatch:
            self.dispatch_background(job.id)
        return job

    def dispatch_background(self, job_id: int) -> asyncio.Task[None]:
        """Schedule `run_job(job_id)` as a tracked background task."""
        task = asyncio.create_task(self.run_job(job_id))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)
        return task

    async def _execute_work_unit(
        self,
        unit: _WorkUnit,
        *,
        module: str,
        operation: str,
        dry_run: bool,
        payload: dict[str, Any],
        client: SophosXMLClient,
        semaphore: asyncio.Semaphore,
    ) -> _ItemOutcome:
        async with semaphore:
            if unit.username is None or unit.password is None:
                return _ItemOutcome(
                    item_id=unit.item_id,
                    firewall_id=unit.firewall_id,
                    status=JobItemStatus.FAILED,
                    api_version_used=unit.known_api_version,
                    response_code=None,
                    message="Credenciais nao cadastradas no cofre.",
                    diff_summary=None,
                    connectivity_status=None,
                )

            active_ip = await client.resolve_active_ip(
                unit.candidate_ips,
                unit.api_port,
                preferred_ip=unit.preferred_ip,
            )
            if active_ip is None:
                return _ItemOutcome(
                    item_id=unit.item_id,
                    firewall_id=unit.firewall_id,
                    status=JobItemStatus.SKIPPED_OFFLINE,
                    api_version_used=unit.known_api_version,
                    response_code=None,
                    message=f"Firewall inacessivel na porta {unit.api_port}.",
                    diff_summary=None,
                    connectivity_status=ConnectivityStatus.OFFLINE,
                    active_ip=None,
                )

            handler = self._handler_registry.resolve(module, operation)
            initial_api_ver = unit.known_api_version or DEFAULT_FALLBACK_API_VERSION
            try:
                mutation = await handler.prepare(
                    client=client,
                    host=active_ip,
                    port=unit.api_port,
                    username=unit.username,
                    password=unit.password,
                    api_version=initial_api_ver,
                    sfos_version=unit.sfos_version,
                    module=module,
                    operation=operation,
                    payload=payload,
                )
            except (
                HostOperationError,
                PayloadCompatibilityError,
                UnsupportedOperationError,
            ) as exc:
                if isinstance(exc, HostOperationError):
                    item_status = (
                        JobItemStatus.SKIPPED_OFFLINE
                        if exc.connectivity_status == ConnectivityStatus.OFFLINE
                        else JobItemStatus.FAILED
                    )
                    resolved_ip = (
                        active_ip if item_status != JobItemStatus.SKIPPED_OFFLINE else None
                    )
                    return _ItemOutcome(
                        item_id=unit.item_id,
                        firewall_id=unit.firewall_id,
                        status=item_status,
                        api_version_used=initial_api_ver,
                        response_code=exc.response_code,
                        message=exc.message,
                        diff_summary=None,
                        connectivity_status=exc.connectivity_status,
                        active_ip=resolved_ip,
                    )
                return _ItemOutcome(
                    item_id=unit.item_id,
                    firewall_id=unit.firewall_id,
                    status=JobItemStatus.FAILED,
                    api_version_used=initial_api_ver,
                    response_code=None,
                    message=str(exc),
                    diff_summary=None,
                    connectivity_status=ConnectivityStatus.ONLINE,
                    active_ip=active_ip,
                )

            try:
                diff = compute_xml_diff(mutation.before_xml, mutation.after_xml)
            except XMLParseError as exc:
                return _ItemOutcome(
                    item_id=unit.item_id,
                    firewall_id=unit.firewall_id,
                    status=JobItemStatus.FAILED,
                    api_version_used=mutation.api_version_used,
                    response_code=mutation.response_code,
                    message=f"Erro ao calcular diff XML: {exc}",
                    diff_summary=None,
                    connectivity_status=ConnectivityStatus.ONLINE,
                    active_ip=active_ip,
                )

            if dry_run:
                return _ItemOutcome(
                    item_id=unit.item_id,
                    firewall_id=unit.firewall_id,
                    status=(
                        JobItemStatus.DRY_RUN_OK
                        if diff["changed"]
                        else JobItemStatus.NO_CHANGES
                    ),
                    api_version_used=mutation.api_version_used,
                    response_code=mutation.response_code or "200",
                    message=mutation.message or diff["summary"],
                    diff_summary=diff,
                    connectivity_status=ConnectivityStatus.ONLINE,
                    active_ip=active_ip,
                )

            if not diff["changed"]:
                return _ItemOutcome(
                    item_id=unit.item_id,
                    firewall_id=unit.firewall_id,
                    status=JobItemStatus.NO_CHANGES,
                    api_version_used=mutation.api_version_used,
                    response_code=mutation.response_code or "200",
                    message=mutation.message or "Nenhuma alteracao necessaria.",
                    diff_summary=diff,
                    connectivity_status=ConnectivityStatus.ONLINE,
                    active_ip=active_ip,
                )

            set_resp = await handler.apply(
                client=client,
                host=active_ip,
                port=unit.api_port,
                username=unit.username,
                password=unit.password,
                api_version=mutation.api_version_used,
                sfos_version=unit.sfos_version,
                module=module,
                mutation=mutation,
            )

            if set_resp.ok:
                return _ItemOutcome(
                    item_id=unit.item_id,
                    firewall_id=unit.firewall_id,
                    status=JobItemStatus.SUCCESS,
                    api_version_used=set_resp.api_version_echo or mutation.api_version_used,
                    response_code=set_resp.response_code or "200",
                    message=set_resp.message or "Aplicado com sucesso.",
                    diff_summary=diff,
                    connectivity_status=ConnectivityStatus.ONLINE,
                    active_ip=active_ip,
                    entity_name=mutation.entity_name,
                    before_xml=mutation.before_xml,
                    after_xml=mutation.after_xml,
                    create_snapshot=True,
                )

            fail_status = (
                JobItemStatus.SKIPPED_OFFLINE
                if set_resp.connectivity_status == ConnectivityStatus.OFFLINE
                else JobItemStatus.FAILED
            )
            return _ItemOutcome(
                item_id=unit.item_id,
                firewall_id=unit.firewall_id,
                status=fail_status,
                api_version_used=set_resp.api_version_echo or mutation.api_version_used,
                response_code=set_resp.response_code,
                message=set_resp.message or "Falha ao aplicar alteracao na XML API.",
                diff_summary=diff,
                connectivity_status=set_resp.connectivity_status,
                active_ip=active_ip if fail_status != JobItemStatus.SKIPPED_OFFLINE else None,
            )

    async def run_job(self, job_id: int) -> None:
        """Execute a queued job across its target firewalls and publish SSE updates."""
        async with self._session_factory() as db:
            job = await db.scalar(
                select(Job)
                .options(
                    selectinload(Job.items),
                    selectinload(Job.operator),
                )
                .where(Job.id == job_id)
            )
            if job is None:
                return

            fw_ids = [item.firewall_id for item in job.items]
            firewalls = list(
                (
                    await db.scalars(
                        select(Firewall)
                        .options(selectinload(Firewall.credential))
                        .where(Firewall.id.in_(fw_ids))
                    )
                ).all()
            )
            fw_by_id = {fw.id: fw for fw in firewalls}

            crypto: CryptoService | None = None
            crypto_err: str | None = None
            try:
                crypto = self._crypto_factory()
            except VaultError as exc:
                crypto_err = str(exc)

            job.status = JobStatus.RUNNING.value
            await db.commit()

            self._broadcaster.publish(
                job.id,
                {
                    "event": "job_update",
                    "job_id": job.id,
                    "status": serialize_job_status(job.status, dry_run=job.dry_run),
                    "message": "Execucao iniciada.",
                },
            )

            work_units: list[_WorkUnit] = []
            items_by_id = {item.id: item for item in job.items}

            for item in job.items:
                fw = fw_by_id.get(item.firewall_id)
                if fw is None:
                    continue
                username: str | None = None
                password: str | None = None
                if fw.credential is not None and crypto is not None:
                    try:
                        username = crypto.decrypt(fw.credential.encrypted_username)
                        password = crypto.decrypt(fw.credential.encrypted_password)
                    except VaultError as exc:
                        logger.error(
                            "Failed to decrypt vault credentials for firewall %s: %s",
                            fw.name,
                            mask_log_message(str(exc)),
                        )

                work_units.append(
                    _WorkUnit(
                        item_id=item.id,
                        firewall_id=fw.id,
                        firewall_name=fw.name,
                        candidate_ips=list(fw.candidate_ips or []),
                        api_port=fw.api_port,
                        preferred_ip=fw.active_ip,
                        known_api_version=fw.api_version,
                        sfos_version=fw.sfos_version,
                        username=username,
                        password=password,
                    )
                )

            if crypto_err is not None:
                logger.error("Vault unavailable during job %s: %s", job.id, crypto_err)

            client = self._client_factory()
            semaphore = asyncio.Semaphore(self._effective_concurrency())
            tasks = [
                asyncio.create_task(
                    self._execute_work_unit(
                        unit,
                        module=job.module,
                        operation=job.operation,
                        dry_run=job.dry_run,
                        payload=dict(job.payload_json or {}),
                        client=client,
                        semaphore=semaphore,
                    )
                )
                for unit in work_units
            ]

            success_count = 0
            failed_count = 0

            for completed_task in asyncio.as_completed(tasks):
                outcome = await completed_task
                item = items_by_id[outcome.item_id]
                fw = fw_by_id[outcome.firewall_id]
                now = datetime.now(UTC)

                if outcome.create_snapshot and outcome.before_xml is not None:
                    snapshot = EntitySnapshot(
                        firewall_id=fw.id,
                        module=job.module,
                        entity_name=outcome.entity_name,
                        before_xml=outcome.before_xml,
                        after_xml=outcome.after_xml,
                    )
                    db.add(snapshot)
                    await db.flush()
                    item.snapshot_id = snapshot.id

                item.status = outcome.status.value
                item.api_version_used = outcome.api_version_used
                item.response_code = outcome.response_code
                item.message = outcome.message
                item.diff_summary = outcome.diff_summary
                item.finished_at = now

                if outcome.connectivity_status is not None:
                    fw.connectivity_status = outcome.connectivity_status.value
                    fw.active_ip = outcome.active_ip
                    if outcome.connectivity_status == ConnectivityStatus.ONLINE:
                        fw.last_seen_at = now
                        fw.last_error = None
                    else:
                        fw.last_error = outcome.message

                if outcome.status in (
                    JobItemStatus.SUCCESS,
                    JobItemStatus.DRY_RUN_OK,
                    JobItemStatus.NO_CHANGES,
                ):
                    success_count += 1
                else:
                    failed_count += 1

                job.completed_hosts = success_count
                job.failed_hosts = failed_count
                await db.commit()

                item_out = JobItemOut.from_orm_model(item, dry_run=job.dry_run)
                self._broadcaster.publish(
                    job.id,
                    {
                        "event": "item_update",
                        "job_id": job.id,
                        "status": serialize_job_status(job.status, dry_run=job.dry_run),
                        "item": item_out.model_dump(mode="json"),
                    },
                )

            if success_count > 0 and failed_count == 0:
                job.status = JobStatus.COMPLETED.value
            elif success_count > 0 and failed_count > 0:
                job.status = JobStatus.PARTIAL_SUCCESS.value
            elif job.total_hosts == 0:
                job.status = JobStatus.COMPLETED.value
            else:
                job.status = JobStatus.FAILED.value

            job.finished_at = datetime.now(UTC)

            await record_audit_log(
                db,
                operator=job.operator or "system",
                action="job.finished",
                target_type="job",
                target_id=job.id,
                details={
                    "module": job.module,
                    "operation": job.operation,
                    "dry_run": job.dry_run,
                    "status": serialize_job_status(job.status, dry_run=job.dry_run),
                    "total_items": job.total_hosts,
                    "success_count": success_count,
                    "failed_count": failed_count,
                },
            )
            await db.commit()

            final_status = serialize_job_status(job.status, dry_run=job.dry_run)
            self._broadcaster.publish(
                job.id,
                {
                    "event": "job_update",
                    "job_id": job.id,
                    "status": final_status,
                },
            )
            self._broadcaster.publish(
                job.id,
                {
                    "event": "done",
                    "job_id": job.id,
                    "status": final_status,
                    "message": "Job finalizado.",
                },
            )

    async def rollback_snapshot(
        self,
        db: AsyncSession,
        *,
        snapshot_id: int,
        operator: Operator,
    ) -> RollbackResponse:
        """Restore `EntitySnapshot.before_xml` on the target firewall and mark items rolled back."""
        snapshot = await db.scalar(
            select(EntitySnapshot)
            .options(
                selectinload(EntitySnapshot.firewall).selectinload(Firewall.credential),
                selectinload(EntitySnapshot.job_items),
            )
            .where(EntitySnapshot.id == snapshot_id)
        )
        if snapshot is None:
            raise SnapshotNotFoundError(f"Snapshot {snapshot_id} nao encontrado.")

        fw = snapshot.firewall
        if fw.credential is None:
            raise RollbackExecutionError(
                f"Firewall '{fw.name}' nao possui credenciais cadastradas no cofre."
            )

        crypto = self._crypto_factory()
        username = crypto.decrypt(fw.credential.encrypted_username)
        password = crypto.decrypt(fw.credential.encrypted_password)

        client = self._client_factory()
        active_ip = await client.resolve_active_ip(
            fw.candidate_ips,
            fw.api_port,
            preferred_ip=fw.active_ip,
        )
        if active_ip is None:
            raise RollbackExecutionError(
                f"Firewall '{fw.name}' esta OFFLINE para executar rollback."
            )

        api_ver = fw.api_version or DEFAULT_FALLBACK_API_VERSION
        before_xml = (snapshot.before_xml or "").strip()
        after_xml = (snapshot.after_xml or "").strip()

        if before_xml:
            set_op = "update" if after_xml else "add"
            if before_xml.lstrip().startswith("<SophosEntityBatch"):
                batch_root = parse_xml(before_xml)
                last_resp: SophosResponse | None = None
                for child in list(batch_root):
                    last_resp = await client.set_entity(
                        host=active_ip,
                        port=fw.api_port,
                        username=username,
                        password=password,
                        module=snapshot.module,
                        entity_xml=serialize_xml(child),
                        operation=set_op,
                        api_version=api_ver,
                        sfos_version=fw.sfos_version,
                    )
                    if not last_resp.ok:
                        break
                if last_resp is None:
                    raise RollbackExecutionError("Snapshot em lote vazio.")
                resp = last_resp
            else:
                resp = await client.set_entity(
                    host=active_ip,
                    port=fw.api_port,
                    username=username,
                    password=password,
                    module=snapshot.module,
                    entity_xml=before_xml,
                    operation=set_op,
                    api_version=api_ver,
                    sfos_version=fw.sfos_version,
                )
        elif after_xml:
            resp = await client.remove_entity(
                host=active_ip,
                port=fw.api_port,
                username=username,
                password=password,
                entity_xml=after_xml,
                api_version=api_ver,
            )
        else:
            raise RollbackExecutionError("Snapshot sem XML anterior ou posterior para reverter.")

        if resp.ok:
            for item in snapshot.job_items:
                item.status = JobItemStatus.ROLLED_BACK.value
                item.response_code = resp.response_code or "200"
                item.message = "Snapshot restaurado com sucesso."
                item.finished_at = datetime.now(UTC)

        await record_audit_log(
            db,
            operator=operator,
            action="snapshot.rollback",
            target_type="snapshot",
            target_id=snapshot.id,
            details={
                "firewall_id": fw.id,
                "firewall_name": fw.name,
                "module": snapshot.module,
                "entity_name": snapshot.entity_name,
                "success": resp.ok,
                "response_code": resp.response_code,
            },
        )
        await db.commit()

        return RollbackResponse(
            snapshot_id=snapshot.id,
            status="rolled_back" if resp.ok else "failed",
            response_code=resp.response_code,
            message=resp.message
            or ("Snapshot restaurado com sucesso." if resp.ok else "Falha ao restaurar snapshot."),
        )


_default_runner = JobRunner()


def get_job_runner() -> JobRunner:
    """FastAPI dependency returning the process-wide `JobRunner`."""
    return _default_runner
