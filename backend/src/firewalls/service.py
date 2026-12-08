"""Business logic for firewall inventory management, vault credentials, and fleet probing."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from src.firewalls.schemas import (
    CreateFirewallRequest,
    ProbeFirewallResult,
    UpdateFirewallRequest,
    serialize_connectivity_status,
)
from src.models import ConnectivityStatus, Firewall, FirewallCredential
from src.security.crypto import CryptoService
from src.sophos.adapters import adapter_registry
from src.sophos.client import ProbeResult, SophosXMLClient


class FirewallError(Exception):
    """Base error for firewall inventory operations."""


class FirewallNotFoundError(FirewallError):
    """Raised when a requested firewall ID does not exist."""


class FirewallConflictError(FirewallError):
    """Raised on duplicate firewall name."""


class MissingCredentialsError(FirewallError):
    """Raised when an operation requires vault credentials that have not been set."""


class IncompleteCredentialError(FirewallError):
    """Raised when initializing credentials with only username or only password."""


def _matches_sfos_family(fw: Firewall, sfos_family: str) -> bool:
    target = adapter_registry.extract_major_family(sfos_family) or sfos_family.strip()
    if not target:
        return True
    for raw in (fw.sfos_version, fw.api_version):
        major = adapter_registry.extract_major_family(raw)
        if major == target:
            return True
    return False


async def list_firewalls(
    db: AsyncSession,
    *,
    status: str | None = None,
    group_name: str | None = None,
    sfos_family: str | None = None,
) -> list[Firewall]:
    """List firewalls ordered by name with optional status/group/family filters."""
    stmt = (
        select(Firewall)
        .options(selectinload(Firewall.credential))
        .order_by(Firewall.name.asc())
    )
    rows = list((await db.scalars(stmt)).all())

    if status:
        normalized_status = status.strip().upper()
        if normalized_status == "IP_BLOQUEADO":
            normalized_status = ConnectivityStatus.IP_BLOCKED.value
        rows = [
            fw
            for fw in rows
            if serialize_connectivity_status(fw.connectivity_status) == status.strip().upper()
            or fw.connectivity_status == normalized_status
        ]

    if group_name:
        target_group = group_name.strip()
        rows = [fw for fw in rows if fw.group_name == target_group]

    if sfos_family:
        rows = [fw for fw in rows if _matches_sfos_family(fw, sfos_family)]

    return rows


async def get_firewall_by_id(db: AsyncSession, firewall_id: int) -> Firewall:
    """Load a Firewall with its encrypted credential relationship or raise not found."""
    stmt = (
        select(Firewall)
        .options(selectinload(Firewall.credential))
        .where(Firewall.id == firewall_id)
    )
    fw = await db.scalar(stmt)
    if fw is None:
        raise FirewallNotFoundError(f"Firewall {firewall_id} nao encontrado.")
    return fw


async def get_firewalls_by_ids(
    db: AsyncSession,
    firewall_ids: Sequence[int] | None,
) -> list[Firewall]:
    """Load selected firewalls (or entire inventory when `firewall_ids` is empty/None)."""
    stmt = (
        select(Firewall)
        .options(selectinload(Firewall.credential))
        .order_by(Firewall.name.asc())
    )
    if firewall_ids:
        stmt = stmt.where(Firewall.id.in_(list(firewall_ids)))
    return list((await db.scalars(stmt)).all())


async def create_firewall(
    db: AsyncSession,
    payload: CreateFirewallRequest,
    crypto: CryptoService,
) -> Firewall:
    """Create a new Firewall and encrypt its per-host credentials with Fernet."""
    existing_id = await db.scalar(select(Firewall.id).where(Firewall.name == payload.name))
    if existing_id is not None:
        raise FirewallConflictError(f"Firewall '{payload.name}' ja existe no inventario.")

    fw = Firewall(
        name=payload.name,
        group_name=payload.group_name,
        candidate_ips=payload.candidate_ips,
        api_port=payload.api_port,
        connectivity_status=ConnectivityStatus.UNKNOWN.value,
    )
    fw.credential = FirewallCredential(
        encrypted_username=crypto.encrypt(payload.username),
        encrypted_password=crypto.encrypt(payload.password),
    )
    db.add(fw)
    await db.flush()
    await db.refresh(fw)
    return fw


async def update_firewall(
    db: AsyncSession,
    fw: Firewall,
    payload: UpdateFirewallRequest,
    crypto: CryptoService,
) -> Firewall:
    """Update firewall metadata and/or rotate its encrypted credentials."""
    if payload.name is not None and payload.name != fw.name:
        dup_id = await db.scalar(select(Firewall.id).where(Firewall.name == payload.name))
        if dup_id is not None and dup_id != fw.id:
            raise FirewallConflictError(f"Firewall '{payload.name}' ja existe no inventario.")
        fw.name = payload.name

    if payload.candidate_ips is not None:
        fw.candidate_ips = payload.candidate_ips
    if payload.api_port is not None:
        fw.api_port = payload.api_port
    if "group_name" in payload.model_fields_set:
        fw.group_name = payload.group_name.strip() if payload.group_name else None

    if payload.username is not None or payload.password is not None:
        if fw.credential is None:
            if not payload.username or not payload.password:
                raise IncompleteCredentialError(
                    "Informe usuario e senha para cadastrar as credenciais iniciais no cofre."
                )
            fw.credential = FirewallCredential(
                firewall_id=fw.id,
                encrypted_username=crypto.encrypt(payload.username),
                encrypted_password=crypto.encrypt(payload.password),
            )
        else:
            if payload.username is not None:
                fw.credential.encrypted_username = crypto.encrypt(payload.username)
            if payload.password is not None:
                fw.credential.encrypted_password = crypto.encrypt(payload.password)

    await db.flush()
    return fw


async def delete_firewall(db: AsyncSession, fw: Firewall) -> None:
    """Delete a firewall and cascade its credentials/snapshots/items."""
    await db.delete(fw)
    await db.flush()


@dataclass(frozen=True, slots=True)
class _ProbeTarget:
    firewall_id: int
    candidate_ips: list[str]
    port: int
    preferred_ip: str | None
    known_api_version: str | None
    username: str
    password: str


def _apply_probe_result(fw: Firewall, result: ProbeResult) -> ProbeFirewallResult:
    fw.connectivity_status = result.connectivity_status.value
    fw.active_ip = result.active_ip
    if result.api_version:
        fw.api_version = result.api_version
    if result.sfos_version:
        fw.sfos_version = result.sfos_version
    fw.last_error = result.last_error
    if result.connectivity_status == ConnectivityStatus.ONLINE:
        fw.last_seen_at = datetime.now(UTC)

    return ProbeFirewallResult(
        firewall_id=fw.id,
        name=fw.name,
        active_ip=fw.active_ip,
        sfos_version=fw.sfos_version,
        api_version=fw.api_version,
        connectivity_status=serialize_connectivity_status(fw.connectivity_status),
        last_error=fw.last_error,
    )


async def probe_single_firewall(
    db: AsyncSession,
    fw: Firewall,
    *,
    client: SophosXMLClient,
    crypto: CryptoService,
) -> ProbeFirewallResult:
    """Probe a single firewall; raises `MissingCredentialsError` if vault creds are missing."""
    if fw.credential is None:
        raise MissingCredentialsError(
            f"Firewall '{fw.name}' nao possui credenciais cadastradas no cofre."
        )

    username = crypto.decrypt(fw.credential.encrypted_username)
    password = crypto.decrypt(fw.credential.encrypted_password)
    result = await client.probe_firewall(
        candidate_ips=fw.candidate_ips,
        port=fw.api_port,
        username=username,
        password=password,
        known_api_version=fw.api_version,
        preferred_ip=fw.active_ip,
    )
    mapped = _apply_probe_result(fw, result)
    await db.flush()
    return mapped


async def probe_batch_firewalls(
    db: AsyncSession,
    firewalls: Sequence[Firewall],
    *,
    client: SophosXMLClient,
    crypto: CryptoService,
    max_concurrency: int = 4,
) -> list[ProbeFirewallResult]:
    """Probe multiple firewalls concurrently without sharing `AsyncSession` across tasks.

    Firewalls lacking stored vault credentials are marked `UNKNOWN` without hitting
    the network so the rest of the batch proceeds safely.
    """
    fw_by_id: dict[int, Firewall] = {}
    targets: list[_ProbeTarget] = []
    results_by_id: dict[int, ProbeFirewallResult] = {}

    for fw in firewalls:
        fw_by_id[fw.id] = fw
        if fw.credential is None:
            fw.connectivity_status = ConnectivityStatus.UNKNOWN.value
            fw.last_error = "Credenciais nao cadastradas no cofre."
            results_by_id[fw.id] = ProbeFirewallResult(
                firewall_id=fw.id,
                name=fw.name,
                active_ip=fw.active_ip,
                sfos_version=fw.sfos_version,
                api_version=fw.api_version,
                connectivity_status=ConnectivityStatus.UNKNOWN.value,
                last_error=fw.last_error,
            )
            continue

        targets.append(
            _ProbeTarget(
                firewall_id=fw.id,
                candidate_ips=list(fw.candidate_ips or []),
                port=fw.api_port,
                preferred_ip=fw.active_ip,
                known_api_version=fw.api_version,
                username=crypto.decrypt(fw.credential.encrypted_username),
                password=crypto.decrypt(fw.credential.encrypted_password),
            )
        )

    semaphore = asyncio.Semaphore(max(1, max_concurrency))

    async def _run_target(target: _ProbeTarget) -> tuple[int, ProbeResult]:
        async with semaphore:
            probe_res = await client.probe_firewall(
                candidate_ips=target.candidate_ips,
                port=target.port,
                username=target.username,
                password=target.password,
                known_api_version=target.known_api_version,
                preferred_ip=target.preferred_ip,
            )
            return target.firewall_id, probe_res

    if targets:
        completed = await asyncio.gather(*(_run_target(t) for t in targets))
        for fw_id, probe_res in completed:
            results_by_id[fw_id] = _apply_probe_result(fw_by_id[fw_id], probe_res)

    await db.flush()
    return [results_by_id[fw.id] for fw in firewalls]
