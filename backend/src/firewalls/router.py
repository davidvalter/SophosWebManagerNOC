"""FastAPI routes for firewall inventory CRUD, Ansible import, and fleet probes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.ansible_bridge.importer import import_firewalls_from_inventory
from src.auth.dependencies import get_current_operator, require_role
from src.config import get_settings
from src.database import get_db
from src.firewalls.schemas import (
    CreateFirewallRequest,
    FirewallOut,
    ImportAnsibleResponse,
    ProbeFirewallResult,
    ProbeRequest,
    ProbeResponse,
    UpdateFirewallRequest,
    firewall_audit_snapshot,
)
from src.firewalls.service import (
    FirewallConflictError,
    FirewallNotFoundError,
    IncompleteCredentialError,
    MissingCredentialsError,
    create_firewall,
    delete_firewall,
    get_firewall_by_id,
    get_firewalls_by_ids,
    list_firewalls,
    probe_batch_firewalls,
    probe_single_firewall,
    update_firewall,
)
from src.models import Operator
from src.security.crypto import CryptoService, VaultConfigError, get_crypto_service
from src.security.masking import record_audit_log
from src.sophos.client import SophosXMLClient

router = APIRouter(prefix="/api/firewalls", tags=["firewalls"])


def get_vault_crypto() -> CryptoService:
    """Resolve `CryptoService` dependency, turning missing vault config into HTTP 500."""
    try:
        return get_crypto_service()
    except VaultConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Credential vault is not configured.",
        ) from exc


def get_sophos_client() -> SophosXMLClient:
    """Instantiate configured `SophosXMLClient` (overridable in tests)."""
    settings = get_settings()
    return SophosXMLClient(timeout=settings.SOPHOS_REQUEST_TIMEOUT)


@router.get("", response_model=list[FirewallOut])
async def list_fleet_firewalls(
    status_filter: str | None = Query(default=None, alias="status"),
    group_name: str | None = Query(default=None),
    sfos_family: str | None = Query(default=None),
    _operator: Operator = Depends(get_current_operator),
    db: AsyncSession = Depends(get_db),
) -> list[FirewallOut]:
    """List all firewalls in inventory with masked credential availability status."""
    firewalls = await list_firewalls(
        db,
        status=status_filter,
        group_name=group_name,
        sfos_family=sfos_family,
    )
    return [FirewallOut.from_orm_model(fw) for fw in firewalls]


@router.post("", response_model=FirewallOut, status_code=status.HTTP_201_CREATED)
async def create_fleet_firewall(
    payload: CreateFirewallRequest,
    operator: Operator = Depends(require_role("admin", "operator")),
    db: AsyncSession = Depends(get_db),
    crypto: CryptoService = Depends(get_vault_crypto),
) -> FirewallOut:
    """Register a firewall and store its encrypted API credentials in the vault."""
    try:
        fw = await create_firewall(db, payload, crypto)
    except FirewallConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    await record_audit_log(
        db,
        operator=operator,
        action="firewall.create",
        target_type="firewall",
        target_id=fw.id,
        details=firewall_audit_snapshot(fw),
    )
    await db.commit()
    return FirewallOut.from_orm_model(fw)


@router.post("/import-ansible", response_model=ImportAnsibleResponse)
async def import_ansible_inventory(
    operator: Operator = Depends(require_role("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> ImportAnsibleResponse:
    """Import firewalls from `Ansible/inventory/firewalls.yml` into local MySQL."""
    try:
        summary = await import_firewalls_from_inventory(db)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    await record_audit_log(
        db,
        operator=operator,
        action="firewall.import_ansible",
        target_type="firewall",
        target_id="ansible_inventory",
        details={
            "imported_count": summary.imported_count,
            "updated_count": summary.updated_count,
            "skipped_count": summary.skipped_count,
        },
    )
    await db.commit()
    return ImportAnsibleResponse(
        imported_count=summary.imported_count,
        updated_count=summary.updated_count,
        skipped_count=summary.skipped_count,
        firewalls=[FirewallOut.from_orm_model(fw) for fw in summary.firewalls],
    )


@router.post("/probe", response_model=ProbeResponse)
async def probe_fleet_firewalls(
    payload: ProbeRequest | None = None,
    operator: Operator = Depends(require_role("admin", "operator")),
    db: AsyncSession = Depends(get_db),
    crypto: CryptoService = Depends(get_vault_crypto),
    client: SophosXMLClient = Depends(get_sophos_client),
) -> ProbeResponse:
    """Probe connectivity and SFOS APIVersion for selected firewalls (or whole fleet)."""
    target_ids = payload.firewall_ids if payload else None
    firewalls = await get_firewalls_by_ids(db, target_ids)
    settings = get_settings()

    results = await probe_batch_firewalls(
        db,
        firewalls,
        client=client,
        crypto=crypto,
        max_concurrency=settings.MAX_CONCURRENT_FIREWALLS,
    )
    await record_audit_log(
        db,
        operator=operator,
        action="firewall.probe_batch",
        target_type="firewall",
        target_id=",".join(str(fw.id) for fw in firewalls[:10]) or "fleet",
        details={
            "probed_count": len(results),
            "statuses": {r.name: r.connectivity_status for r in results},
        },
    )
    await db.commit()
    return ProbeResponse(probed_count=len(results), results=results)


@router.get("/{firewall_id}", response_model=FirewallOut)
async def read_firewall(
    firewall_id: int,
    _operator: Operator = Depends(get_current_operator),
    db: AsyncSession = Depends(get_db),
) -> FirewallOut:
    """Return details for a single firewall without exposing credentials."""
    try:
        fw = await get_firewall_by_id(db, firewall_id)
    except FirewallNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return FirewallOut.from_orm_model(fw)


@router.patch("/{firewall_id}", response_model=FirewallOut)
async def patch_firewall(
    firewall_id: int,
    payload: UpdateFirewallRequest,
    operator: Operator = Depends(require_role("admin", "operator")),
    db: AsyncSession = Depends(get_db),
    crypto: CryptoService = Depends(get_vault_crypto),
) -> FirewallOut:
    """Update firewall metadata or replace encrypted vault credentials."""
    try:
        fw = await get_firewall_by_id(db, firewall_id)
        updated = await update_firewall(db, fw, payload, crypto)
    except FirewallNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except FirewallConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except IncompleteCredentialError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    await record_audit_log(
        db,
        operator=operator,
        action="firewall.update",
        target_type="firewall",
        target_id=updated.id,
        details=firewall_audit_snapshot(updated),
    )
    await db.commit()
    return FirewallOut.from_orm_model(updated)


@router.delete("/{firewall_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_firewall(
    firewall_id: int,
    operator: Operator = Depends(require_role("admin", "operator")),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Remove a firewall and its associated credentials from inventory."""
    try:
        fw = await get_firewall_by_id(db, firewall_id)
    except FirewallNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    snapshot = firewall_audit_snapshot(fw)
    await delete_firewall(db, fw)
    await record_audit_log(
        db,
        operator=operator,
        action="firewall.delete",
        target_type="firewall",
        target_id=firewall_id,
        details=snapshot,
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{firewall_id}/probe", response_model=ProbeFirewallResult)
async def probe_single_fleet_firewall(
    firewall_id: int,
    operator: Operator = Depends(require_role("admin", "operator")),
    db: AsyncSession = Depends(get_db),
    crypto: CryptoService = Depends(get_vault_crypto),
    client: SophosXMLClient = Depends(get_sophos_client),
) -> ProbeFirewallResult:
    """Probe connectivity and SFOS APIVersion for a single firewall."""
    try:
        fw = await get_firewall_by_id(db, firewall_id)
        result = await probe_single_firewall(db, fw, client=client, crypto=crypto)
    except FirewallNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except MissingCredentialsError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    await record_audit_log(
        db,
        operator=operator,
        action="firewall.probe",
        target_type="firewall",
        target_id=fw.id,
        details={
            "name": fw.name,
            "connectivity_status": result.connectivity_status,
            "active_ip": result.active_ip,
            "api_version": result.api_version,
            "sfos_version": result.sfos_version,
        },
    )
    await db.commit()
    return result
