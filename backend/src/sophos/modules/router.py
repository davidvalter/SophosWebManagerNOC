"""Live inspection endpoint `GET /api/modules/{module}/inspect` for Sophos modules."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from src.auth.dependencies import get_current_operator
from src.database import get_db
from src.firewalls.router import get_sophos_client, get_vault_crypto
from src.firewalls.service import FirewallNotFoundError, get_firewall_by_id
from src.models import ConnectivityStatus, Operator
from src.security.crypto import CryptoService
from src.security.masking import mask_xml_secrets, record_audit_log
from src.sophos.adapters import DEFAULT_FALLBACK_API_VERSION
from src.sophos.client import SophosXMLClient
from src.sophos.modules.access_profiles import parse_admin_profiles
from src.sophos.modules.firewall_rules import parse_firewall_rules
from src.sophos.modules.hosts import HOST_KINDS, parse_hosts_by_kind
from src.sophos.modules.users import parse_users_lightweight

router = APIRouter(prefix="/api/modules", tags=["modules"])

SUPPORTED_INSPECT_MODULES = frozenset(
    {"access-profiles", "users", "hosts", "firewall-rules"}
)


class InspectResponse(BaseModel):
    """Response format aligned with `frontend/src/types/api.ts` `InspectResponse`."""

    firewall_id: int
    firewall_name: str
    module: str
    api_version_used: str | None = None
    entities: list[dict[str, Any]] = Field(default_factory=list)
    count: int = 0
    raw_xml: str | None = None


def _filter_by_search(entities: list[dict[str, Any]], search: str | None) -> list[dict[str, Any]]:
    if not search or not search.strip():
        return entities
    needle = search.strip().lower()
    return [
        item
        for item in entities
        if needle in str(item.get("name") or "").lower()
        or needle in str(item.get("description") or "").lower()
        or needle in str(item.get("fqdn") or "").lower()
    ]


@router.get("/{module}/inspect", response_model=InspectResponse)
async def inspect_module_entities(
    module: str,
    firewall_id: int = Query(..., ge=1),
    kind: str | None = Query(default=None),
    user_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    include_raw_xml: bool = Query(default=False),
    operator: Operator = Depends(get_current_operator),
    db: AsyncSession = Depends(get_db),
    crypto: CryptoService = Depends(get_vault_crypto),
    client: SophosXMLClient = Depends(get_sophos_client),
) -> InspectResponse:
    """Fetch and parse live Sophos entities for one of the 4 priority modules."""
    normalized_module = module.strip().lower()
    if normalized_module not in SUPPORTED_INSPECT_MODULES:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Modulo '{module}' nao suportado.",
        )

    try:
        fw = await get_firewall_by_id(db, firewall_id)
    except FirewallNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    if fw.credential is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Firewall '{fw.name}' nao possui credenciais cadastradas no cofre.",
        )

    username = crypto.decrypt(fw.credential.encrypted_username)
    password = crypto.decrypt(fw.credential.encrypted_password)

    active_ip = await client.resolve_active_ip(
        fw.candidate_ips,
        fw.api_port,
        preferred_ip=fw.active_ip,
    )
    if active_ip is None:
        fw.connectivity_status = ConnectivityStatus.OFFLINE.value
        fw.active_ip = None
        fw.last_error = f"Inacessivel na porta {fw.api_port}."
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Firewall '{fw.name}' esta OFFLINE.",
        )

    api_ver = fw.api_version or DEFAULT_FALLBACK_API_VERSION
    entities: list[dict[str, Any]] = []
    raw_xml_chunks: list[str] = []
    api_version_used: str | None = api_ver

    if normalized_module == "hosts":
        requested_kinds = list(HOST_KINDS)
        if kind and kind.strip().lower() != "all":
            matched_kind = next(
                (k for k in HOST_KINDS if k.lower() == kind.strip().lower()),
                None,
            )
            if matched_kind is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Parametro kind invalido: '{kind}'.",
                )
            requested_kinds = [matched_kind]

        for host_kind in requested_kinds:
            resp = await client.get_entities(
                host=active_ip,
                port=fw.api_port,
                username=username,
                password=password,
                entity_tag=host_kind,
                api_version=api_ver,
            )
            if not resp.ok:
                fw.connectivity_status = resp.connectivity_status.value
                fw.last_error = resp.message
                await db.commit()
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=resp.message or f"Erro ao consultar {host_kind} no firewall.",
                )
            if resp.api_version_echo:
                api_version_used = resp.api_version_echo
            entities.extend(parse_hosts_by_kind(resp.root, host_kind))
            if include_raw_xml and resp.raw_xml:
                raw_xml_chunks.append(mask_xml_secrets(resp.raw_xml))

        entities = _filter_by_search(entities, search)
    else:
        tag_map = {
            "access-profiles": "AdministrationProfile",
            "users": "User",
            "firewall-rules": "FirewallRule",
        }
        entity_tag = tag_map[normalized_module]
        resp = await client.get_entities(
            host=active_ip,
            port=fw.api_port,
            username=username,
            password=password,
            entity_tag=entity_tag,
            api_version=api_ver,
        )
        if not resp.ok:
            fw.connectivity_status = resp.connectivity_status.value
            fw.last_error = resp.message
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=resp.message or f"Erro ao consultar {entity_tag} no firewall.",
            )
        if resp.api_version_echo:
            api_version_used = resp.api_version_echo

        if normalized_module == "access-profiles":
            entities = _filter_by_search(parse_admin_profiles(resp.root), search)
        elif normalized_module == "users":
            entities = parse_users_lightweight(
                resp.raw_xml,
                user_type=user_type,
                search=search,
            )
        elif normalized_module == "firewall-rules":
            entities = _filter_by_search(parse_firewall_rules(resp.root), search)

        if include_raw_xml and resp.raw_xml:
            raw_xml_chunks.append(mask_xml_secrets(resp.raw_xml))

    fw.connectivity_status = ConnectivityStatus.ONLINE.value
    fw.active_ip = active_ip
    if api_version_used:
        fw.api_version = api_version_used
    fw.last_error = None
    fw.last_seen_at = datetime.now(UTC)

    await record_audit_log(
        db,
        operator=operator,
        action="module.inspect",
        target_type="firewall",
        target_id=fw.id,
        details={
            "firewall_id": fw.id,
            "firewall_name": fw.name,
            "module": normalized_module,
            "count": len(entities),
        },
    )
    await db.commit()

    return InspectResponse(
        firewall_id=fw.id,
        firewall_name=fw.name,
        module=normalized_module,
        api_version_used=api_version_used,
        entities=entities,
        count=len(entities),
        raw_xml="\n".join(raw_xml_chunks) if raw_xml_chunks else None,
    )
