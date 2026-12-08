"""Importer for `Ansible/inventory/firewalls.yml` into the `firewalls` MySQL table."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from src.config import PROJECT_ROOT
from src.database import AsyncSessionLocal, engine
from src.models import ConnectivityStatus, Firewall
from src.sophos.adapters import adapter_registry

DEFAULT_INVENTORY_PATH = PROJECT_ROOT / "Ansible" / "inventory" / "firewalls.yml"


@dataclass(frozen=True, slots=True)
class AnsibleFirewallEntry:
    """Normalized host entry parsed from `Ansible/inventory/firewalls.yml`."""

    name: str
    group_name: str | None
    candidate_ips: list[str]
    api_port: int
    api_version: str | None
    sfos_version: str | None


@dataclass(slots=True)
class ImportSummary:
    """Counters and resulting ORM objects from an Ansible inventory import."""

    imported_count: int
    updated_count: int
    skipped_count: int
    firewalls: list[Firewall]


def _normalize_ips(raw_ips: Any, fallback_host: str) -> list[str]:
    candidates: list[str] = []
    if isinstance(raw_ips, list):
        for item in raw_ips:
            text = str(item).strip()
            if text and text not in candidates:
                candidates.append(text)
    elif isinstance(raw_ips, str) and raw_ips.strip():
        candidates.append(raw_ips.strip())

    if not candidates and fallback_host.strip():
        candidates.append(fallback_host.strip())
    return candidates


def _walk_group(
    group_name: str,
    group_data: dict[str, Any],
    inherited_vars: dict[str, Any],
    collected: dict[str, AnsibleFirewallEntry],
) -> None:
    current_vars = dict(inherited_vars)
    raw_vars = group_data.get("vars")
    if isinstance(raw_vars, dict):
        current_vars.update(raw_vars)

    raw_hosts = group_data.get("hosts")
    if isinstance(raw_hosts, dict):
        for host_name, host_vars in raw_hosts.items():
            host_dict = host_vars if isinstance(host_vars, dict) else {}
            merged = dict(current_vars)
            merged.update(host_dict)

            name = str(host_name).strip()
            if not name:
                continue

            port_raw = merged.get("api_port", 7777)
            try:
                api_port = int(port_raw)
            except (TypeError, ValueError):
                api_port = 7777

            raw_api_ver = merged.get("sophos_apiversion")
            api_ver: str | None = None
            sfos_ver: str | None = None
            if group_name != "fw_pending" and raw_api_ver:
                api_ver = str(raw_api_ver).strip() or None
                sfos_ver = adapter_registry.map_api_version_to_sfos(api_ver)

            candidate_ips = _normalize_ips(host_dict.get("fw_ips"), name)
            collected[name] = AnsibleFirewallEntry(
                name=name,
                group_name=group_name if group_name not in ("all", "firewalls") else None,
                candidate_ips=candidate_ips,
                api_port=api_port,
                api_version=api_ver,
                sfos_version=sfos_ver,
            )

    raw_children = group_data.get("children")
    if isinstance(raw_children, dict):
        for child_name, child_data in raw_children.items():
            child_dict = child_data if isinstance(child_data, dict) else {}
            _walk_group(str(child_name), child_dict, current_vars, collected)


def parse_ansible_inventory(
    inventory_path: Path | None = None,
) -> list[AnsibleFirewallEntry]:
    """Parse Ansible YAML inventory and return ordered `AnsibleFirewallEntry` records."""
    path = inventory_path or DEFAULT_INVENTORY_PATH
    if not path.is_file():
        raise FileNotFoundError(f"Ansible inventory file not found: {path}")

    raw_doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw_doc, dict):
        raise ValueError(f"Invalid Ansible inventory YAML format: {path}")

    collected: dict[str, AnsibleFirewallEntry] = {}
    root_all = raw_doc.get("all")
    if isinstance(root_all, dict):
        _walk_group("all", root_all, {}, collected)
    else:
        for key, value in raw_doc.items():
            if isinstance(value, dict):
                _walk_group(str(key), value, {}, collected)

    return list(collected.values())


async def import_firewalls_from_inventory(
    db: AsyncSession,
    *,
    inventory_path: Path | None = None,
) -> ImportSummary:
    """Import or update inventory records from `firewalls.yml` without overwriting creds."""
    entries = parse_ansible_inventory(inventory_path)

    existing_rows = (
        await db.scalars(
            select(Firewall).options(selectinload(Firewall.credential))
        )
    ).all()
    existing_by_name = {fw.name: fw for fw in existing_rows}

    imported_count = 0
    updated_count = 0
    skipped_count = 0
    touched: list[Firewall] = []

    for entry in entries:
        existing = existing_by_name.get(entry.name)
        if existing is None:
            fw = Firewall(
                name=entry.name,
                group_name=entry.group_name,
                candidate_ips=entry.candidate_ips,
                api_port=entry.api_port,
                api_version=entry.api_version,
                sfos_version=entry.sfos_version,
                connectivity_status=ConnectivityStatus.UNKNOWN.value,
            )
            db.add(fw)
            existing_by_name[entry.name] = fw
            touched.append(fw)
            imported_count += 1
            continue

        changed = False
        if existing.candidate_ips != entry.candidate_ips:
            existing.candidate_ips = entry.candidate_ips
            changed = True
        if existing.api_port != entry.api_port:
            existing.api_port = entry.api_port
            changed = True
        if existing.group_name != entry.group_name:
            existing.group_name = entry.group_name
            changed = True
        if existing.api_version is None and entry.api_version is not None:
            existing.api_version = entry.api_version
            changed = True
        if existing.sfos_version is None and entry.sfos_version is not None:
            existing.sfos_version = entry.sfos_version
            changed = True

        touched.append(existing)
        if changed:
            updated_count += 1
        else:
            skipped_count += 1

    await db.flush()
    return ImportSummary(
        imported_count=imported_count,
        updated_count=updated_count,
        skipped_count=skipped_count,
        firewalls=touched,
    )


async def _run_cli_import() -> None:
    try:
        async with AsyncSessionLocal() as session:
            summary = await import_firewalls_from_inventory(session)
            await session.commit()
            print(
                f"Ansible import complete: imported={summary.imported_count}, "
                f"updated={summary.updated_count}, skipped={summary.skipped_count}, "
                f"total={len(summary.firewalls)}"
            )
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(_run_cli_import())
