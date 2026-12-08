"""Module (a): Sophos `AdministrationProfile` XML parsing, templates, and job handler."""

from __future__ import annotations

from typing import Any
from xml.etree import ElementTree as ET

from src.jobs.handlers import (
    DefaultXMLJobHandler,
    HostOperationError,
    PayloadCompatibilityError,
    PreparedMutation,
    UnsupportedOperationError,
)
from src.sophos.adapters import DEFAULT_FALLBACK_API_VERSION, adapter_registry
from src.sophos.client import SophosXMLClient
from src.sophos.xml_utils import (
    XMLParseError,
    escape_xml_text,
    parse_xml,
    serialize_xml,
)

ALLOWED_ACCESS_LEVELS = frozenset({"Read-Write", "Read-Only", "None"})

DEFAULT_PROFILE_NAME = "Perfil Opty Admin"
DEFAULT_PROFILE_DESC = "Perfil administrativo automatizado - Opty"

# Canonical permissions matching Ansible/roles/access_profile/templates/perfil_opty.xml.j2
OPTY_ADMIN_PERMISSIONS: dict[str, Any] = {
    "Dashboard": "Read-Write",
    "Wizard": "Read-Only",
    "Objects": "Read-Write",
    "Network": "Read-Write",
    "Firewall": "Read-Write",
    "IPS": "Read-Write",
    "WebFilter": "Read-Write",
    "CloudApplicationDashboard": "Read-Write",
    "ZeroDayProtection": "Read-Write",
    "ApplicationFilter": "Read-Write",
    "QoS": "Read-Write",
    "EmailProtection": "Read-Write",
    "TrafficDiscovery": "Read-Write",
    "System": {
        "_access": "Read-Write",
        "Profile": "None",
        "Password": "None",
        "CentralManagement": "Read-Write",
        "Backup": "None",
        "Restore": "None",
        "Firmware": "Read-Write",
        "Licensing": "None",
        "Services": "Read-Write",
        "Updates": "Read-Write",
        "RebootShutdown": "Read-Write",
        "HA": "Read-Write",
        "DownloadCertificates": "Read-Write",
        "OtherCertificateConfiguration": "Read-Write",
        "Diagnostics": "Read-Write",
        "OtherSystemConfiguration": "Read-Write",
    },
    "WirelessProtection": {
        "_access": "Read-Write",
        "WirelessProtectionOverview": "Read-Write",
        "WirelessProtectionSettings": "Read-Write",
        "WirelessProtectionNetworkNetwork": "Read-Write",
        "WirelessProtectionAccessPoint": "Read-Write",
        "WirelessProtectionMesh": "Read-Write",
    },
    "Identity": {
        "_access": "Read-Only",
        "Authentication": "Read-Only",
        "Groups": "Read-Only",
        "Users": "Read-Only",
        "Administrators": "Read-Only",
        "GuestUsersManagement": "Read-Write",
        "OtherGuestUserSettings": "Read-Write",
        "Policy": "Read-Write",
        "TestExternalServerConnectivity": "Read-Write",
        "ManageLiveUser": "Read-Write",
    },
    "VPN": {
        "_access": "Read-Write",
        "ConnectTunnel": "Read-Write",
        "OtherVPNConfigurations": "Read-Write",
    },
    "WAF": {
        "_access": "Read-Write",
        "Alerts": "Read-Only",
        "OtherWAFConfiguration": "Read-Write",
    },
    "LogsReports": {
        "_access": "Read-Write",
        "Configuration": "Read-Write",
        "LogViewer": "Read-Only",
        "ReportsAccess": "Read-Write",
        "Four-EyeAuthenticationSettings": "Read-Write",
        "De-Anonymization": "Read-Write",
    },
}


def parse_admin_profiles(root: ET.Element | None) -> list[dict[str, Any]]:
    """Parse `<AdministrationProfile>` elements from a Sophos `<Get>` response."""
    if root is None:
        return []

    profiles: list[dict[str, Any]] = []
    for elem in root.findall(".//AdministrationProfile"):
        name_el = elem.find("Name")
        if name_el is None or not (name_el.text or "").strip():
            continue

        desc_el = elem.find("Description")
        permissions: dict[str, Any] = {}
        for child in list(elem):
            if child.tag in ("Name", "Description", "Status"):
                continue
            subchildren = list(child)
            if subchildren:
                nested: dict[str, str] = {}
                section_text = (child.text or "").strip()
                if section_text:
                    nested["_access"] = section_text
                for sub in subchildren:
                    nested[sub.tag] = (sub.text or "").strip()
                permissions[child.tag] = nested
            else:
                permissions[child.tag] = (child.text or "").strip()

        profiles.append(
            {
                "name": name_el.text.strip(),
                "description": (desc_el.text or "").strip() if desc_el is not None else "",
                "permissions": permissions,
            }
        )
    return profiles


def _validate_permission_values(perms: dict[str, Any]) -> None:
    for key, value in perms.items():
        if isinstance(value, dict):
            _validate_permission_values(value)
        elif (
            isinstance(value, str)
            and value.strip()
            and value.strip() not in ALLOWED_ACCESS_LEVELS
        ):
            raise UnsupportedOperationError(
                f"Nivel de permissao invalido em '{key}': '{value}'."
            )


def _apply_permissions_to_element(
    root: ET.Element,
    permissions: dict[str, Any],
) -> None:
    for tag, value in permissions.items():
        if isinstance(value, dict):
            section = root.find(tag)
            if section is None:
                section = ET.SubElement(root, tag)
            if "_access" in value and value["_access"] is not None:
                section.text = str(value["_access"]).strip()
            for sub_tag, sub_val in value.items():
                if sub_tag == "_access" or sub_val is None:
                    continue
                child = section.find(sub_tag)
                if child is None:
                    child = ET.SubElement(section, sub_tag)
                child.text = str(sub_val).strip()
        elif value is not None:
            leaf = root.find(tag)
            if leaf is None:
                leaf = ET.SubElement(root, tag)
            leaf.text = str(value).strip()


def _merge_explicit_overrides(
    base_perms: dict[str, Any],
    payload: dict[str, Any],
) -> dict[str, Any]:
    merged: dict[str, Any] = {
        k: (dict(v) if isinstance(v, dict) else v)
        for k, v in base_perms.items()
    }
    raw_perms = payload.get("permissions")
    if isinstance(raw_perms, dict):
        for key, val in raw_perms.items():
            if isinstance(val, dict) and isinstance(merged.get(key), dict):
                merged[key] = {**merged[key], **val}
            else:
                merged[key] = val

    alias_map = {
        "de_anonymization": ("LogsReports", "De-Anonymization"),
        "cloud_application_dashboard": ("CloudApplicationDashboard", None),
        "zero_day_protection": ("ZeroDayProtection", None),
    }
    for alias, (top_key, sub_key) in alias_map.items():
        if payload.get(alias) is not None:
            if sub_key is None:
                merged[top_key] = str(payload[alias]).strip()
            else:
                section = merged.get(top_key)
                if not isinstance(section, dict):
                    section = {"_access": "Read-Write"}
                section[sub_key] = str(payload[alias]).strip()
                merged[top_key] = section
    return merged


class AccessProfilesHandler(DefaultXMLJobHandler):
    """Handler for `access-profiles` (`AdministrationProfile`) across SFOS 19.x-22.x."""

    def validate_for_firewall(
        self,
        *,
        module: str,
        operation: str,
        payload: dict[str, Any],
        api_version: str | None,
        sfos_version: str | None,
        firewall_name: str,
    ) -> None:
        super().validate_for_firewall(
            module=module,
            operation=operation,
            payload=payload,
            api_version=api_version,
            sfos_version=sfos_version,
            firewall_name=firewall_name,
        )

        op = operation.strip().lower()
        if op == "get":
            return

        if isinstance(payload.get("permissions"), dict):
            _validate_permission_values(payload["permissions"])

        if op == "delete":
            name = str(payload.get("name") or payload.get("entity_name") or "").strip()
            if not name:
                raise UnsupportedOperationError("Informe 'name' para remover perfil de acesso.")
            return

        raw_xml = payload.get("entity_xml") or payload.get("after_xml")
        if raw_xml and (api_version or sfos_version):
            adapter = adapter_registry.get_adapter(
                api_version=api_version,
                sfos_version=sfos_version,
            )
            if not adapter.supports_de_anonymization and "De-Anonymization" in str(raw_xml):
                raise PayloadCompatibilityError(
                    f"Firewall '{firewall_name}' ({adapter.family}) nao suporta "
                    "campo(s): De-Anonymization."
                )

        if not raw_xml:
            preset = str(payload.get("preset") or "").strip().lower()
            name = str(payload.get("name") or payload.get("entity_name") or "").strip()
            if not name and preset != "opty_admin":
                raise UnsupportedOperationError(
                    "Informe 'name' (ou preset='opty_admin') para criar/atualizar perfil."
                )

    async def prepare(
        self,
        *,
        client: SophosXMLClient,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str,
        sfos_version: str | None,
        module: str,
        operation: str,
        payload: dict[str, Any],
    ) -> PreparedMutation:
        if payload.get("entity_xml") or payload.get("after_xml"):
            return await super().prepare(
                client=client,
                host=host,
                port=port,
                username=username,
                password=password,
                api_version=api_version,
                sfos_version=sfos_version,
                module=module,
                operation=operation,
                payload=payload,
            )

        preset = str(payload.get("preset") or "").strip().lower()
        profile_name = str(
            payload.get("name")
            or payload.get("entity_name")
            or (DEFAULT_PROFILE_NAME if preset == "opty_admin" else "")
        ).strip()
        if not profile_name:
            raise UnsupportedOperationError("Nome do perfil de acesso nao informado.")

        filter_xml = f'<Filter key="Name" criteria="=" value="{escape_xml_text(profile_name)}"/>'
        get_resp = await client.get_entities(
            host=host,
            port=port,
            username=username,
            password=password,
            entity_tag="AdministrationProfile",
            api_version=api_version,
            filter_xml=filter_xml,
        )
        if not get_resp.ok:
            raise HostOperationError(
                connectivity_status=get_resp.connectivity_status,
                response_code=get_resp.response_code,
                message=get_resp.message or "Falha ao consultar AdministrationProfile.",
            )

        effective_ver = (
            get_resp.api_version_echo or api_version or DEFAULT_FALLBACK_API_VERSION
        )
        adapter = adapter_registry.get_adapter(
            api_version=effective_ver,
            sfos_version=sfos_version,
        )
        unsupported = adapter.unsupported_fields(module, payload)
        if unsupported:
            raise PayloadCompatibilityError(
                f"Appliance ({adapter.family}) nao suporta campo(s): {', '.join(unsupported)}."
            )

        matched_elem: ET.Element | None = None
        if get_resp.root is not None:
            for item in get_resp.root.findall(".//AdministrationProfile"):
                name_el = item.find("Name")
                if name_el is not None and (name_el.text or "").strip() == profile_name:
                    matched_elem = item
                    break

        before_xml = ""
        if matched_elem is not None:
            cleaned = adapter.sanitize_element(
                "AdministrationProfile",
                parse_xml(serialize_xml(matched_elem)),
            )
            before_xml = serialize_xml(cleaned)

        op = operation.strip().lower()
        if op == "delete":
            return PreparedMutation(
                entity_name=profile_name,
                before_xml=before_xml,
                after_xml="",
                set_operation="remove",
                api_version_used=effective_ver,
                response_code=get_resp.response_code,
                message=get_resp.message,
            )

        if matched_elem is not None:
            target_elem = parse_xml(before_xml)
        else:
            target_elem = ET.Element("AdministrationProfile")
            ET.SubElement(target_elem, "Name").text = profile_name

        desc_val = payload.get("description")
        if desc_val is None and (preset == "opty_admin" or matched_elem is None):
            desc_val = DEFAULT_PROFILE_DESC
        if desc_val is not None:
            desc_el = target_elem.find("Description")
            if desc_el is None:
                desc_el = ET.Element("Description")
                # Place Description right after Name
                name_idx = next(
                    (idx for idx, ch in enumerate(target_elem) if ch.tag == "Name"),
                    0,
                )
                target_elem.insert(name_idx + 1, desc_el)
            desc_el.text = str(desc_val).strip()

        base_perms: dict[str, Any] = (
            OPTY_ADMIN_PERMISSIONS
            if (preset == "opty_admin" or op == "apply_template" or matched_elem is None)
            else {}
        )
        merged_perms = _merge_explicit_overrides(base_perms, payload)
        if not adapter.supports_de_anonymization and "LogsReports" in merged_perms:
            logs_cfg = merged_perms["LogsReports"]
            if isinstance(logs_cfg, dict):
                logs_cfg.pop("De-Anonymization", None)
        _apply_permissions_to_element(target_elem, merged_perms)

        try:
            after_xml = serialize_xml(
                adapter.sanitize_element("AdministrationProfile", target_elem)
            )
        except XMLParseError as exc:
            raise UnsupportedOperationError(f"Erro ao gerar XML de perfil: {exc}") from exc

        return PreparedMutation(
            entity_name=profile_name,
            before_xml=before_xml,
            after_xml=after_xml,
            set_operation="update" if before_xml else "add",
            api_version_used=effective_ver,
            response_code=get_resp.response_code,
            message=get_resp.message,
        )
