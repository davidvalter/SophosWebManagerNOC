"""Pydantic schemas for firewall inventory, probe diagnostics, and Ansible import."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from src.models import ConnectivityStatus, Firewall


def serialize_connectivity_status(status: str | ConnectivityStatus) -> str:
    """Serialize internal DB connectivity status into the frontend API contract."""
    value = status.value if isinstance(status, ConnectivityStatus) else str(status)
    if value == ConnectivityStatus.IP_BLOCKED.value:
        return "IP_BLOQUEADO"
    return value


def _clean_candidate_ips(ips: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in ips:
        item = raw.strip()
        if item and item not in cleaned:
            cleaned.append(item)
    if not cleaned:
        raise ValueError("Informe ao menos um IP ou hostname valido em candidate_ips.")
    return cleaned


class FirewallOut(BaseModel):
    """Public firewall representation (never includes decrypted or encrypted credentials)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    group_name: str | None = None
    candidate_ips: list[str]
    active_ip: str | None = None
    api_port: int
    sfos_version: str | None = None
    api_version: str | None = None
    connectivity_status: str
    last_seen_at: datetime | None = None
    has_credentials: bool
    last_error: str | None = None

    @classmethod
    def from_orm_model(cls, fw: Firewall) -> FirewallOut:
        """Build FirewallOut safely from an ORM Firewall instance."""
        has_creds = getattr(fw, "credential", None) is not None
        return cls(
            id=fw.id,
            name=fw.name,
            group_name=fw.group_name,
            candidate_ips=list(fw.candidate_ips or []),
            active_ip=fw.active_ip,
            api_port=fw.api_port,
            sfos_version=fw.sfos_version,
            api_version=fw.api_version,
            connectivity_status=serialize_connectivity_status(fw.connectivity_status),
            last_seen_at=fw.last_seen_at,
            has_credentials=has_creds,
            last_error=fw.last_error,
        )


class CreateFirewallRequest(BaseModel):
    """Payload to register a new firewall and encrypt its individual API credentials."""

    name: str = Field(..., min_length=1, max_length=120)
    candidate_ips: list[str] = Field(..., min_length=1)
    api_port: int = Field(default=7777, ge=1, le=65535)
    group_name: str | None = Field(default=None, max_length=80)
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)

    @field_validator("name", "username")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Campo obrigatorio nao pode ficar em branco.")
        return cleaned

    @field_validator("group_name")
    @classmethod
    def strip_optional_group(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("candidate_ips")
    @classmethod
    def validate_candidate_ips(cls, value: list[str]) -> list[str]:
        return _clean_candidate_ips(value)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if not value:
            raise ValueError("Senha nao pode ficar vazia.")
        return value


class UpdateFirewallRequest(BaseModel):
    """Payload for partial firewall metadata and/or vault credential updates."""

    name: str | None = Field(default=None, min_length=1, max_length=120)
    candidate_ips: list[str] | None = None
    api_port: int | None = Field(default=None, ge=1, le=65535)
    group_name: str | None = Field(default=None, max_length=80)
    username: str | None = Field(default=None, min_length=1, max_length=128)
    password: str | None = Field(default=None, min_length=1, max_length=256)

    @field_validator("name", "username")
    @classmethod
    def strip_optional_non_empty(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Valor nao pode ficar em branco.")
        return cleaned

    @field_validator("candidate_ips")
    @classmethod
    def validate_optional_ips(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return _clean_candidate_ips(value)

    @field_validator("password")
    @classmethod
    def validate_optional_password(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value:
            raise ValueError("Senha nao pode ficar vazia.")
        return value


class ProbeRequest(BaseModel):
    """Optional list of target firewall IDs for batch probing (empty = entire fleet)."""

    firewall_ids: list[int] | None = None


class ProbeFirewallResult(BaseModel):
    """Per-firewall result emitted by single or batch connectivity probes."""

    firewall_id: int
    name: str
    active_ip: str | None = None
    sfos_version: str | None = None
    api_version: str | None = None
    connectivity_status: str
    last_error: str | None = None


class ProbeResponse(BaseModel):
    """Batch probe aggregate response."""

    probed_count: int
    results: list[ProbeFirewallResult]


class ImportAnsibleResponse(BaseModel):
    """Summary returned by `/api/firewalls/import-ansible`."""

    imported_count: int
    updated_count: int
    skipped_count: int
    firewalls: list[FirewallOut] = Field(default_factory=list)


def firewall_audit_snapshot(fw: Firewall) -> dict[str, Any]:
    """Return non-sensitive firewall metadata suitable for audit logs."""
    return {
        "name": fw.name,
        "group_name": fw.group_name,
        "candidate_ips": list(fw.candidate_ips or []),
        "api_port": fw.api_port,
        "has_credentials": getattr(fw, "credential", None) is not None,
    }
